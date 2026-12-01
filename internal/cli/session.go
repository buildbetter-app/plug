package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

type Session struct {
	Client             *client.Client
	Authority          string
	Out                io.Writer
	Err                io.Writer
	JSON               bool
	HumanPresence      map[string]any
	LastID             string
	LastRevision       string
	scalarReferences   *bool
	probeScopeContract func(context.Context) (bool, error)

	createMemberships map[createRetry]json.RawMessage
	createRetryOrder  []createRetry
}

const maxCreateRetries = 64

// Match the original create parameters and client as well as the retry key.
// The membership itself may be supplied explicitly on a retry.
type createRetry struct {
	client  *client.Client
	key     string
	request [sha256.Size]byte
}

type lostCreateResponse struct {
	retry createRetry
	err   error
}

func (e *lostCreateResponse) Error() string { return e.err.Error() }
func (e *lostCreateResponse) Unwrap() error { return e.err }

func isIndeterminateCreateError(err error) bool {
	var wireErr *wire.Error
	if !errors.As(err, &wireErr) {
		return true
	}
	details := wireErr.Data.Details
	return wireErr.Data.Code == "busy" &&
		(details["outcome"] == "unknown" || details["committedRevision"] != nil || details["responsePending"] == true)
}

func (s *Session) Run(ctx context.Context, args []string) error {
	return s.run(ctx, args, nil)
}

func (s *Session) run(ctx context.Context, args []string, retry *lostCreateResponse) error {
	if s.Client == nil || s.Out == nil || s.Err == nil {
		return fmt.Errorf("session is not configured")
	}
	if retry == nil && len(args) > 0 {
		switch args[0] {
		case "dump":
			return s.dump(ctx, args[1:])
		case "restore":
			return s.restore(ctx, args[1:])
		}
	}
	args = append([]string(nil), args...)
	for i, a := range args {
		switch a {
		case "@last":
			if s.LastID == "" {
				return fmt.Errorf("@last has no previous write ID")
			}
			args[i] = s.LastID
		case "@revision":
			if s.LastRevision == "" {
				return fmt.Errorf("@revision has no previous write revision")
			}
			args[i] = s.LastRevision
		}
	}
	scope := s.Client.Scope()
	cmd, err := parseCommand(args, scope != nil)
	if err != nil {
		return err
	}
	var create createRetry
	if cmd.Method == "bead.create" && scope != nil {
		params := maps.Clone(cmd.Params)
		delete(params, "membership")
		raw, err := json.Marshal(params)
		if err != nil {
			return err
		}
		create = createRetry{s.Client, cmd.Key, sha256.Sum256(raw)}
	}
	if retry != nil && create != retry.retry {
		return fmt.Errorf("expected the same create with --idempotency-key %s: %w", retry.retry.key, retry.err)
	}
	if s.probeScopeContract != nil && hasOntologyProjectFlag(args) {
		typed, err := s.probeScopeContract(ctx)
		if err != nil {
			return err
		}
		if typed {
			return removedCLIProject()
		}
	}
	if err := s.resolveNodeArguments(ctx, cmd); err != nil {
		return err
	}
	if cmd.Method == "bead.create" {
		member := s.createMemberships[create]
		if cmd.Params["membership"] == nil && member != nil {
			cmd.Params["membership"] = member
		} else if err := s.prepareCreateMembership(ctx, cmd.Params, scope); err != nil {
			return err
		}
	}
	if cmd.AllEvents {
		return s.allEvents(ctx, cmd)
	}
	result, err := s.Client.Call(ctx, cmd.Method, cmd.Params, cmd.Key)
	if err != nil {
		var refusal *wire.Error
		if errors.As(err, &refusal) && refusal.Data.Code == "scope_selector_removed" {
			if _, legacy := cmd.Params["project"]; legacy {
				return removedCLIProject()
			}
			return err
		}
		if result.IdempotencyKey != "" {
			fmt.Fprintf(s.Err, "write idempotency key: %s\n", result.IdempotencyKey)
			if member, inferred := cmd.Params["membership"].(json.RawMessage); cmd.Method == "bead.create" && inferred {
				fmt.Fprintf(s.Err, "write create membership: %s\n", member)
				create.key = result.IdempotencyKey
				s.rememberCreateMembership(create, member)
				if isIndeterminateCreateError(err) {
					return &lostCreateResponse{retry: create, err: err}
				}
			}
		}
		return s.nodeRefError(err)
	}
	if create.key != "" {
		s.forgetCreateMembership(create)
	}
	decoded, err := wire.DecodeJSON(result.JSON)
	if err != nil {
		return err
	}
	object, _ := decoded.(map[string]any)
	commit := object
	if nested, ok := object["commit"].(map[string]any); ok {
		// Gate results wrap the canonical commit beside gate state and approval
		// count. Keep session aliases and warning handling tied to that commit as
		// with bead writes.
		commit = nested
	}
	if warnings, ok := commit["warnings"].([]any); ok {
		for _, item := range warnings {
			warning, _ := item.(map[string]any)
			if _, err := fmt.Fprintf(s.Err, "warning [%v]: %v", warning["code"], warning["message"]); err != nil {
				return err
			}
			if details, ok := warning["details"]; ok {
				raw, _ := json.Marshal(details)
				if _, err := fmt.Fprintf(s.Err, " %s", raw); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintln(s.Err); err != nil {
				return err
			}
		}
	}
	if revision, ok := commit["revision"].(json.Number); ok {
		s.LastRevision = revision.String()
	}
	if results, ok := commit["results"].([]any); ok {
		for _, item := range results {
			row, _ := item.(map[string]any)
			ref, _ := row["ref"].(map[string]any)
			if id, ok := ref["id"].(string); ok && id != "" {
				s.LastID = id
				break
			}
		}
	}
	if s.JSON || cmd.Method == "agent.brief" || strings.HasPrefix(cmd.Method, "memory.") {
		_, err := fmt.Fprintln(s.Out, string(result.JSON))
		return err
	}
	return s.format(object)
}

func (s *Session) rememberCreateMembership(retry createRetry, member json.RawMessage) {
	if s.createMemberships == nil {
		s.createMemberships = make(map[createRetry]json.RawMessage)
	}
	if _, exists := s.createMemberships[retry]; exists {
		return
	}
	if len(s.createRetryOrder) == maxCreateRetries {
		s.forgetCreateMembership(s.createRetryOrder[0])
	}
	s.createMemberships[retry] = member
	s.createRetryOrder = append(s.createRetryOrder, retry)
}

func (s *Session) forgetCreateMembership(retry createRetry) {
	delete(s.createMemberships, retry)
	if i := slices.Index(s.createRetryOrder, retry); i >= 0 {
		s.createRetryOrder = slices.Delete(s.createRetryOrder, i, i+1)
	}
}

func (s *Session) prepareCreateMembership(ctx context.Context, params map[string]any, scope *model.ScopeSelector) error {
	if member, explicit := params["membership"].(model.CreateMembership); explicit {
		if member.Target != nil {
			if scope == nil || *member.Target != *scope {
				return fmt.Errorf("--membership target requires a matching --scope TYPE/ID")
			}
			// Named create binds the target through _meta.scope.
			member.Target = nil
			params["membership"] = member
		}
		return nil
	}
	if scope == nil {
		return nil
	}
	result, err := s.Client.Call(ctx, "ontology.get", map[string]any{}, "")
	if err != nil {
		return fmt.Errorf("cannot read ontology for automatic membership (supply --membership JSON): %w", err)
	}
	var response struct {
		Document json.RawMessage
	}
	if err := json.Unmarshal(result.JSON, &response); err != nil {
		return fmt.Errorf("invalid ontology.get response: %w", err)
	}
	doc, err := ontology.Decode(response.Document)
	if err != nil {
		return fmt.Errorf("cannot read the effective ontology document (supply --membership JSON): %w", err)
	}
	member, err := inferCreateMembership(doc, params["type"].(string), scope.Type)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(member)
	if err != nil {
		return err
	}
	params["membership"] = json.RawMessage(raw)
	return nil
}

func inferCreateMembership(doc ontology.Document, typ, scopeType string) (map[string]any, error) {
	var names []string
	for name, relation := range doc.ScopeRelations {
		edge, exists := doc.EdgeKinds[relation.EdgeKind]
		if !relation.Archived && exists && !edge.Archived && slices.Contains(relation.SourceTypes, typ) && slices.Contains(relation.TargetScopeTypes, scopeType) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no membership relation for node type %q in scope type %q. Supply --membership JSON or omit --scope", typ, scopeType)
	}
	if len(names) > 1 {
		slices.Sort(names)
		return nil, fmt.Errorf("multiple membership relations for node type %q in scope type %q (%s). Supply --membership JSON", typ, scopeType, strings.Join(names, ", "))
	}
	name := names[0]
	relation := doc.ScopeRelations[name]
	properties := map[string]any{}
	addProperty := func(property string, value any) error {
		if previous, present := properties[property]; present && !reflect.DeepEqual(previous, value) {
			return fmt.Errorf("membership relation %q has conflicting values for property %q. Supply --membership JSON", name, property)
		}
		properties[property] = value
		return nil
	}
	for _, predicate := range relation.Membership.Predicates {
		if predicate.Min > 0 {
			if err := addProperty(predicate.Property, predicate.Equals); err != nil {
				return nil, err
			}
		}
	}
	overlay := relation.Membership.Overlay
	if overlay.Mode == ontology.ScopeOverlayFromPredicate && overlay.Property != "" {
		if err := addProperty(overlay.Property, overlay.Equals); err != nil {
			return nil, err
		}
	}
	var missing []string
	for property, field := range doc.EdgeKinds[relation.EdgeKind].Properties {
		if _, present := properties[property]; field.Required && !present {
			missing = append(missing, property)
		}
	}
	if len(missing) != 0 {
		slices.Sort(missing)
		return nil, fmt.Errorf("membership relation %q needs values for required properties (%s). Supply --membership JSON", name, strings.Join(missing, ", "))
	}
	member := map[string]any{"relation": name}
	if len(properties) != 0 {
		member["properties"] = properties
	}
	return member, nil
}

// HumanPresence is supplied by an interactive host when it has a trusted D32
// verifier. The CLI never manufactures a challenge or proof. The empty shape
// keeps the frozen RPC schema satisfied so the server can return its typed,
// fail-closed human_presence_required error when no verifier is configured.
func (s *Session) humanPresence() map[string]any {
	if len(s.HumanPresence) == 0 {
		return map[string]any{"mode": "presence_check", "challenge": "", "proof": ""}
	}
	return cloneAnyMap(s.HumanPresence)
}

func (s *Session) dump(ctx context.Context, args []string) error {
	cmd, err := ParseCommand(append([]string{"dump"}, args...))
	if err != nil {
		return err
	}
	path := cmd.Params["output"].(string)
	history := cmd.Params["history"].(string)
	pageSize := cmd.Params["pageSize"].(int)
	var archive bytes.Buffer
	var spool *os.File
	var total int64
	appendChunk := func(chunk []byte) error {
		if spool == nil && total+int64(len(chunk)) > dumpformat.MaxArchiveBytes {
			file, createErr := os.CreateTemp(filepath.Dir(path), ".plug-dump-*")
			if createErr != nil {
				return createErr
			}
			if _, createErr = file.Write(archive.Bytes()); createErr != nil {
				_ = file.Close()
				_ = os.Remove(file.Name())
				return createErr
			}
			archive.Reset()
			spool = file
		}
		if spool != nil {
			_, err := spool.Write(chunk)
			if err != nil {
				return err
			}
		} else {
			_, _ = archive.Write(chunk)
		}
		total += int64(len(chunk))
		return nil
	}
	defer func() {
		if spool != nil {
			_ = spool.Close()
			_ = os.Remove(spool.Name())
		}
	}()
	cursor := ""
	dumpID := ""
	var page uint64
	for {
		params := map[string]any{"history": history, "pageSize": pageSize}
		if presence := s.humanPresence(); presence != nil {
			params["humanPresence"] = presence
		}
		if cursor != "" {
			params["cursor"] = cursor
		}
		result, err := s.Client.Call(ctx, "admin.dump", params, "")
		if err != nil {
			return err
		}
		value, err := wire.DecodeJSON(result.JSON)
		if err != nil {
			return err
		}
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("admin.dump returned a non-object")
		}
		gotID, _ := object["dumpId"].(string)
		if gotID == "" || (dumpID != "" && gotID != dumpID) {
			return fmt.Errorf("dump identity changed while paging")
		}
		dumpID = gotID
		gotPage, ok := object["page"].(json.Number)
		if !ok || gotPage.String() != strconv.FormatUint(page, 10) {
			return fmt.Errorf("dump page sequence changed")
		}
		encoded, _ := object["data"].(string)
		chunk, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return fmt.Errorf("dump page is not base64: %w", err)
		}
		if expected, _ := object["sha256"].(string); expected != "" {
			sum := sha256.Sum256(chunk)
			if expected != fmt.Sprintf("%x", sum[:]) {
				return fmt.Errorf("dump page checksum mismatch")
			}
		}
		if err := appendChunk(chunk); err != nil {
			return err
		}
		done, _ := object["done"].(bool)
		if done {
			break
		}
		next, ok := object["nextPage"].(json.Number)
		if !ok {
			return fmt.Errorf("admin.dump omitted nextPage")
		}
		page, err = strconv.ParseUint(next.String(), 10, 64)
		if err != nil || page != uint64(total/int64(pageSize)) {
			return fmt.Errorf("admin.dump returned an invalid nextPage")
		}
		cursor = dumpID + ":" + next.String()
	}
	if spool == nil {
		if _, err := dumpformat.Read(bytes.NewReader(archive.Bytes())); err != nil {
			return fmt.Errorf("dump failed final validation: %w", err)
		}
		if err := os.WriteFile(path, archive.Bytes(), 0o600); err != nil {
			return err
		}
	} else {
		if err := spool.Sync(); err != nil {
			return err
		}
		info, err := spool.Stat()
		if err != nil {
			return err
		}
		if _, err := dumpformat.ReadNativeHeadStream(ctx, spool, info.Size()); err != nil {
			return fmt.Errorf("dump failed final validation: %w", err)
		}
		if err := spool.Close(); err != nil {
			return err
		}
		if err := os.Rename(spool.Name(), path); err != nil {
			return err
		}
		spool = nil
	}
	_, err = fmt.Fprintf(s.Out, "wrote %s\n", path)
	return err
}

func (s *Session) restore(ctx context.Context, args []string) error {
	cmd, err := ParseCommand(append([]string{"restore"}, args...))
	if err != nil {
		return err
	}
	path := cmd.Params["path"].(string)
	history := cmd.Params["history"].(string)
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	var input io.Reader = io.NewSectionReader(file, 0, size)
	var archive *dumpformat.Archive
	if size > dumpformat.MaxArchiveBytes {
		stream, err := dumpformat.ReadNativeHeadStream(ctx, file, size)
		if err != nil {
			return fmt.Errorf("restore archive validation failed: %w", err)
		}
		archive = stream.Archive
	} else {
		data := make([]byte, size)
		if _, err := io.ReadFull(file, data); err != nil {
			return err
		}
		archive, err = dumpformat.Read(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("restore archive validation failed: %w", err)
		}
		input = bytes.NewReader(data)
	}
	defer archive.ReleaseNativeDecoded()
	manifestBytes, ok := archive.Member("manifest.json")
	if !ok {
		return fmt.Errorf("restore archive has no manifest")
	}
	manifestValue, err := wire.DecodeJSON(manifestBytes)
	if err != nil {
		return err
	}
	manifest, ok := manifestValue.(map[string]any)
	if !ok {
		return fmt.Errorf("restore manifest is not an object")
	}
	beginParams := map[string]any{"manifest": manifest, "history": history}
	if presence := s.humanPresence(); presence != nil {
		beginParams["humanPresence"] = presence
	}
	begin, err := s.Client.Call(ctx, "admin.restore.begin", beginParams, "")
	if err != nil {
		return err
	}
	statusValue, err := wire.DecodeJSON(begin.JSON)
	if err != nil {
		return err
	}
	status, ok := statusValue.(map[string]any)
	if !ok {
		return fmt.Errorf("restore begin returned a non-object")
	}
	restoreID, _ := status["restoreId"].(string)
	if restoreID == "" {
		return fmt.Errorf("restore begin omitted restoreId")
	}
	buffer := make([]byte, 1<<20)
	for page, remaining := uint64(0), size; remaining > 0; page++ {
		chunk := buffer[:min(int64(len(buffer)), remaining)]
		if _, err := io.ReadFull(input, chunk); err != nil {
			return fmt.Errorf("read restore page %d: %w", page, err)
		}
		sum := sha256.Sum256(chunk)
		chunkParams := map[string]any{
			"restoreId": restoreID, "page": page, "data": base64.StdEncoding.EncodeToString(chunk), "sha256": fmt.Sprintf("%x", sum[:]),
		}
		if presence := s.humanPresence(); presence != nil {
			chunkParams["humanPresence"] = presence
		}
		_, err := s.Client.Call(ctx, "admin.restore.chunk", chunkParams, "")
		if err != nil {
			return err
		}
		remaining -= int64(len(chunk))
	}
	canonical, err := json.Marshal(archive.Manifest())
	if err != nil {
		return err
	}
	sum := sha256.Sum256(canonical)
	finishParams := map[string]any{"restoreId": restoreID, "manifestSha256": fmt.Sprintf("%x", sum[:])}
	if presence := s.humanPresence(); presence != nil {
		finishParams["humanPresence"] = presence
	}
	finish, err := s.Client.Call(ctx, "admin.restore.finish", finishParams, "")
	if err != nil {
		return err
	}
	if s.JSON {
		_, err = fmt.Fprintln(s.Out, string(finish.JSON))
		return err
	}
	_, err = fmt.Fprintf(s.Out, "restored %s\n", path)
	return err
}

func cloneAnyMap(value map[string]any) map[string]any {
	result := make(map[string]any, len(value))
	for key, item := range value {
		result[key] = item
	}
	return result
}

func (s *Session) format(object map[string]any) error {
	if items, ok := object["items"].([]any); ok {
		if len(items) == 0 {
			_, err := fmt.Fprintln(s.Out, "No beads.")
			return err
		}
		for _, item := range items {
			row, _ := item.(map[string]any)
			if err := s.bead(row); err != nil {
				return err
			}
		}
		if next, ok := object["nextCursor"].(string); ok && next != "" {
			_, err := fmt.Fprintf(s.Out, "Next cursor: %s\n", next)
			return err
		}
		return nil
	}
	if bead, ok := object["bead"].(map[string]any); ok {
		return s.bead(bead)
	}
	if revision, ok := object["revision"]; ok {
		_, err := fmt.Fprintf(s.Out, "revision %v  %s\n", revision, s.LastID)
		return err
	}
	raw, err := json.Marshal(object)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(s.Out, string(raw))
	return err
}

func (s *Session) bead(row map[string]any) error {
	fields, _ := row["fields"].(map[string]any)
	title, _ := row["name"].(string)
	if title == "" {
		title, _ = fields["title"].(string)
	}
	status, _ := row["status"].(string)
	_, err := fmt.Fprintf(s.Out, "%v  %s  %s  (revision %v)\n", row["id"], status, title, row["revision"])
	return err
}

// RunInput executes one command array per line against the selected core.
// After an uncertain automatic create, the next command can retry that write
// with its printed key. Other failures stop the session.
// A blocking input must implement io.ReadCloser so cancellation can interrupt
// its pending read. Finite readers need no additional lifetime handling.
func (s *Session) RunInput(ctx context.Context, in io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if input, ok := in.(io.ReadCloser); ok {
		stop := context.AfterFunc(ctx, func() { _ = input.Close() })
		defer stop()
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	line := 0
	var retry *lostCreateResponse
	var unresolved error
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line++
		if strings.TrimSpace(scanner.Text()) == "" {
			continue
		}
		var args []string
		if err := wire.DecodeInto(scanner.Bytes(), &args); err != nil || len(args) == 0 {
			return fmt.Errorf("session line %d: expected a nonempty JSON argv array", line)
		}
		if err := s.run(ctx, args, retry); err != nil {
			lineErr := fmt.Errorf("session line %d: %w", line, err)
			if !errors.As(err, &retry) {
				return lineErr
			}
			unresolved = lineErr
			continue
		}
		retry, unresolved = nil, nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.Join(unresolved, scanner.Err())
}
