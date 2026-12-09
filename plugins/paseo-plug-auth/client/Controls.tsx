import type { PluginHostProps } from "@getpaseo/plugin/client";
import { Pressable, Text, View } from "react-native";
import { role, type Role } from "../shared/settings";

export type Theme = PluginHostProps["theme"];
interface ButtonProps {
  theme: Theme; label: string; onPress(): void; disabled?: boolean; selected?: boolean;
}
export function Button({ theme: { colors }, label, onPress, disabled, selected }: ButtonProps) {
  return <Pressable accessibilityRole="button" accessibilityLabel={label}
    accessibilityState={{ selected, disabled }} disabled={disabled} onPress={onPress}
    style={{ backgroundColor: selected ? colors.accent : colors.surface1, borderColor: colors.border,
      borderWidth: 1, borderRadius: 6, paddingHorizontal: 12, paddingVertical: 8, opacity: disabled ? 0.6 : 1 }}>
    <Text style={{ color: selected ? colors.accentForeground : colors.foreground }}>{label}</Text>
  </Pressable>;
}
export function Roles({ theme, value, onChange, disabled }: {
  theme: Theme; value: Role; onChange(next: Role): void; disabled?: boolean;
}) {
  return <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
    {role.options.map(option => <Button key={option} label={option} theme={theme}
      selected={option === value} disabled={disabled} onPress={() => onChange(option)} />)}
  </View>;
}
