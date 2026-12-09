import type { PluginClientContext } from "@getpaseo/plugin/client";
import { PrincipalPanel } from "./client/PrincipalPanel";
import { BrokerSettings } from "./client/BrokerSettings";

export default function contribute(client: PluginClientContext) {
  const settings = client.addSettingsScreen({
    id: "broker", title: "Plug broker", icon: "KeyRound", Component: BrokerSettings,
  });
  const panel = client.addAgentPanel({
    id: "principal", title: "Plug identity", icon: "Fingerprint", Component: PrincipalPanel,
  });
  return () => { panel(); settings(); };
}
