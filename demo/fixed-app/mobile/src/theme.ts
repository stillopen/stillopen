import { Preferences } from "@capacitor/preferences";

// The light or dark theme the person chose: a setting, fine in plain storage.
export async function saveTheme(theme: "light" | "dark") {
  await Preferences.set({ key: "theme", value: theme });
}
