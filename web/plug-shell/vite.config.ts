import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vitest/config";

const vendor: [string, RegExp][] = [
  ["react", /node_modules\/(react|react-dom|scheduler)\//],
  ["radix", /node_modules\/(@radix-ui|@floating-ui|react-remove-scroll[^/]*|aria-hidden|use-callback-ref|use-sidecar|get-nonce|tslib)\//],
  ["markdown", /node_modules\/(react-markdown|remark-[^/]+|micromark[^/]*|mdast-[^/]+|unist-[^/]+|hast-[^/]+|vfile[^/]*|unified|bail|trough|devlop|property-information|space-separated-tokens|comma-separated-tokens|decode-named-character-reference|character-entities[^/]*|ccount|markdown-table|longest-streak|zwitch|estree-[^/]+|html-url-attributes|trim-lines|is-plain-obj|style-to-[^/]+|inline-style-parser|escape-string-regexp|@ungap)\//],
  ["yjs", /node_modules\/(yjs|lib0)\//],
];

export default defineConfig({
  plugins: [tailwindcss()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          return vendor.find(([, re]) => re.test(id))?.[0];
        },
      },
      onwarn(warning, warn) {
        // Radix ships "use client" directives; they are irrelevant in a SPA bundle.
        if (warning.code === "MODULE_LEVEL_DIRECTIVE") return;
        warn(warning);
      },
    },
  },
  test: { environment: "jsdom", setupFiles: ["./src/test/setup.ts"] },
});
