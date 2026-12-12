import type { JoplinApi } from "./joplin-types.js";
import { registerPaymosPlugin } from "./plugin.js";

declare const joplin: JoplinApi | undefined;

const hostJoplin: JoplinApi | undefined =
  typeof joplin !== "undefined"
    ? joplin
    : (globalThis as { readonly joplin?: JoplinApi }).joplin;

if (hostJoplin) {
  registerPaymosPlugin(hostJoplin);
}
