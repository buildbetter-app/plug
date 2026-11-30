package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Execute selects an explicit server, then PLUG_SERVER, then workspace config,
// then persistent local SQLite. --memory is the explicit disposable local
// choice. The shared server command keeps its own composition lifecycle, while
// client-mode remote failures never open a local store.
func Execute(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	return execute(ctx, args, in, out, errOut, nil)
}

func execute(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer, factory StorageFactory) int {
	if isServerCommand(args) {
		return executeServer(ctx, args, out, errOut)
	}
	o, command, err := parseOptions(args, true)
	if errors.Is(err, ErrHelp) {
		fmt.Fprint(out, Usage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	probe := hasOntologyProjectFlag(command) || o.projectSet && (o.scopeSet || len(command) == 0 ||
		command[0] == "hello" || command[0] == "session" || strings.TrimSpace(o.Project) == "")
	if !probe {
		err = validateCommand(command, o.scopeSet)
		if err != nil && !o.projectSet {
			return commandDiagnostic(out, errOut, err)
		}
		probe = err != nil
	}
	server, source := o.Server, "--server"
	if !o.serverSet {
		server, source = os.Getenv("PLUG_SERVER"), "PLUG_SERVER"
	}
	if server != "" {
		return runRemote(ctx, server, source, o, command, probe, in, out, errOut)
	}
	file, err := resolveFileConfig()
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	if file.serverSet {
		if o.Memory {
			fmt.Fprintln(errOut, "--memory conflicts with server selected by .plug/config.yaml")
			return 2
		}
		return runRemote(ctx, file.server, ".plug/config.yaml", o, command, probe, in, out, errOut)
	}
	if probe {
		if err := validateCommand(command, o.scopeSet); err != nil {
			return commandDiagnostic(out, errOut, err)
		}
	}
	if o.scopeSet {
		fmt.Fprintln(errOut, "invalid_params: --scope requires a migrated server")
		return 2
	}
	if strings.TrimSpace(o.Project) == "" {
		fmt.Fprintln(errOut, "--project must not be empty")
		return 2
	}
	storage := file.storage
	openFactory := factory
	if o.Memory {
		fmt.Fprintln(errOut, "warning: memory storage is disposable; all data is discarded when this process exits")
		storage = StorageConfig{Driver: "memory"}
		if openFactory == nil {
			openFactory = MemoryFactory
		}
	} else if openFactory == nil {
		openFactory = SQLiteFactory
	}
	l, err := OpenLocal(ctx, LocalConfig{Project: o.Project, Agent: o.Agent, Storage: storage, Factory: openFactory})
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	s := &Session{Client: l.Client, Out: out, Err: errOut, JSON: o.JSON}
	err = runSession(ctx, s, command, in)
	closeErr := l.Close()
	if err = errors.Join(err, closeErr); err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}

func runRemote(ctx context.Context, server, source string, o Options, command []string, probe bool, in io.Reader, out, errOut io.Writer) int {
	transport, err := client.NewHTTP(client.HTTPConfig{Server: server, Token: os.Getenv("PLUG_TOKEN")})
	if err != nil {
		fmt.Fprintf(errOut, "%s: %v\n", source, err)
		return 2
	}
	defer transport.Close()
	probeContract := func(ctx context.Context) (bool, error) {
		return remoteHasTypedScopes(ctx, transport, o.Agent)
	}
	if probe {
		typed, err := probeContract(ctx)
		if err != nil {
			fmt.Fprintf(errOut, "%s: %v\n", source, err)
			return 1
		}
		if typed {
			fmt.Fprintf(errOut, "%s: %v\n", source, removedCLIProject())
			return 1
		}
		if o.scopeSet {
			fmt.Fprintf(errOut, "%s: invalid_params: --scope requires a migrated server\n", source)
			return 1
		}
		if err := validateCommand(command, o.scopeSet); err != nil {
			return commandDiagnostic(out, errOut, err)
		}
	}
	if strings.TrimSpace(o.Project) == "" {
		fmt.Fprintln(errOut, "--project must not be empty")
		return 2
	}
	remote, err := remoteClient(transport, o)
	if err == nil {
		session := &Session{Client: remote, Authority: transport.NodeAuthority(), Out: out, Err: errOut, JSON: o.JSON, typedSelector: o.scopeSet}
		if command[0] == "session" {
			session.probeScopeContract = probeContract
		}
		err = runSession(ctx, session, command, in)
	}
	var removed *wire.Error
	if o.projectSet && errors.As(err, &removed) && removed.Data.Code == "scope_selector_removed" {
		err = removedCLIProject()
	}
	if err != nil {
		fmt.Fprintf(errOut, "%s: %v\n", source, err)
		return 1
	}
	return 0
}

func validateCommand(command []string, allowScope bool) error {
	if len(command) == 0 {
		return ErrHelp
	}
	if command[0] == "session" {
		if len(command) != 1 {
			return fmt.Errorf("session takes no arguments")
		}
		return nil
	}
	_, err := parseCommand(command, allowScope)
	return err
}

func commandDiagnostic(out, errOut io.Writer, err error) int {
	if errors.Is(err, ErrHelp) {
		fmt.Fprint(out, Usage)
		return 0
	}
	fmt.Fprintln(errOut, err)
	return 2
}

func remoteClient(transport client.Transport, o Options) (*client.Client, error) {
	if o.scopeSet {
		typ, id, _ := strings.Cut(o.Scope, "/")
		return client.NewScoped(transport, model.ScopeSelector{Type: typ, ID: id}, o.Agent)
	}
	return client.NewSelecting(transport, o.Project, o.Agent, o.projectSet)
}

func remoteHasTypedScopes(ctx context.Context, transport client.Transport, agent string) (bool, error) {
	probe, err := client.New(transport, "local", agent)
	if err != nil {
		return false, err
	}
	result, err := probe.Call(ctx, "node.capabilities", nil, "")
	var remote *wire.Error
	if errors.As(err, &remote) {
		switch remote.Data.Code {
		case "scope_selector_removed":
			return true, nil
		case "method_not_found":
			return false, nil
		}
	}
	if err != nil {
		return false, err
	}
	var fields map[string]any
	if err := wire.DecodeInto(result.JSON, &fields); err != nil {
		return false, err
	}
	return fields["typedScopeSelectors"] == true, nil
}

func removedCLIProject() error {
	return &wire.Error{Code: -32059, Message: "--project has been removed. Use --scope <type>/<id>.", Data: wire.ErrorData{
		Code: "scope_selector_removed", Details: map[string]any{"input": "--project", "replacement": "--scope <type>/<id>"},
	}}
}

func runSession(ctx context.Context, s *Session, command []string, in io.Reader) error {
	if command[0] == "session" {
		return s.RunInput(ctx, in)
	}
	return s.Run(ctx, command)
}
