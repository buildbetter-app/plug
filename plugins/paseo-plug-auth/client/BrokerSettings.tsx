import { useSettings, type PluginSurfaceProps, type SettingsState } from "@getpaseo/plugin/client";
import { useState } from "react";
import { ScrollView, Switch, Text, TextInput, View } from "react-native";
import { brokerSettings, settingsSchema } from "../shared/settings";
import { Button, Roles, type Theme } from "./Controls";

type Schema = typeof settingsSchema;
type State = SettingsState<Schema>;
type Ready = Extract<State, { status: "ready" }>;

function Form({ settings, theme }: { settings: Ready; theme: Theme }) {
  const saved = { values: settings.values, revision: settings.revision, hours: String(settings.values.tokenTtlHours) };
  type Draft = typeof saved;
  const [edits, edit] = useState<Draft | null>(null);
  const { values: draft, revision, hours } = edits ?? saved;
  const setDraft = (values: typeof draft) => edit({ values, revision, hours });
  const [error, setError] = useState("");
  const { colors } = theme;
  function field(label: string, value: string, change: (next: string) => void, numeric = false) {
    return <View style={{ gap: 4 }}>
      <Text style={{ color: colors.foregroundMuted }}>{label}</Text>
      <TextInput accessibilityLabel={label} value={value} onChangeText={change}
        autoCapitalize="none" autoCorrect={false} keyboardType={numeric ? "decimal-pad" : "default"}
        style={{ color: colors.foreground, backgroundColor: colors.surface1, padding: 10,
          borderColor: colors.border, borderWidth: 1, borderRadius: 6 }} />
    </View>;
  }
  const save = async () => {
    const parsed = settingsSchema.safeParse({ ...draft, tokenTtlHours: Number(hours) });
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      setError([issue.path.join("."), issue.message].filter(Boolean).join(" · "));
      return;
    }
    setError("");
    if (await settings.save(parsed.data, revision)) edit(null);
  };
  return <View style={{ gap: 12 }}>
    <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
      <Text style={{ color: colors.foreground }}>Enable provisioning</Text>
      <Switch accessibilityLabel="Enable provisioning" value={draft.enabled}
        onValueChange={enabled => setDraft({ ...draft, enabled })} />
    </View>
    {field("Plug server URL", draft.plugServerUrl, plugServerUrl => setDraft({ ...draft, plugServerUrl }))}
    {field("Space ID", draft.spaceId, spaceId => setDraft({ ...draft, spaceId }))}
    {field("Provisioner token file on daemon (0600)", draft.provisionerTokenFile,
      provisionerTokenFile => setDraft({ ...draft, provisionerTokenFile }))}
    {field("Human sponsor node ULID", draft.defaultHumanSponsorNodeId,
      defaultHumanSponsorNodeId => setDraft({ ...draft, defaultHumanSponsorNodeId }))}
    <Text style={{ color: colors.foregroundMuted }}>Default agent role</Text>
    <Roles theme={theme} value={draft.defaultAgentRole} onChange={defaultAgentRole => setDraft({ ...draft, defaultAgentRole })} />
    {field("Token lifetime in hours", hours, next => edit({ values: draft, revision, hours: next }), true)}
    {Boolean(error || settings.saveError) && <Text style={{ color: colors.statusDanger }}>{error || settings.saveError}</Text>}
    <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
      <Button label="Save" theme={theme} onPress={save} disabled={settings.saving} />
      <Button label="Use saved values" theme={theme} disabled={settings.saving} onPress={() => {
        edit(null); setError(""); void settings.reload();
      }} />
    </View>
  </View>;
}

export function BrokerSettings({ theme, layout }: PluginSurfaceProps) {
  const settings = useSettings(brokerSettings);
  return <ScrollView style={{ backgroundColor: theme.colors.surface0 }} contentContainerStyle={{ padding: layout.compact ? 16 : 24 }}>
    {settings.status === "ready" ? <Form theme={theme} settings={settings} /> : <View style={{ gap: 8 }}>
      <Text style={{ color: theme.colors.foreground }}>{settings.status === "loading" ? "Loading settings…" : settings.error}</Text>
      {settings.status === "error" && <Button theme={theme} label="Retry" onPress={settings.reload} />}
      {settings.status === "invalid" && <Button theme={theme} label="Reset settings" onPress={settings.reset} />}
    </View>}
  </ScrollView>;
}
