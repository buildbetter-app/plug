# Configure the Plug shell with JSON

Each space can define its navigation, project chat, and inline mentions under `plugins["plug.shell"]` in its ontology JSON. The browser reads this manifest from the authenticated space snapshot. Apply edits through the existing ontology plan and apply workflow. The shell picks them up when the ontology revision changes. Existing spaces inherit the settings in `web/plug-shell/src/default-shell.json`.

For example, this space uses bottom navigation on desktop, chat beside the overview on the left, and a full-width Chat tab on phones. Its custom supplier nodes display their trading name in mention suggestions.

```json
{
  "plug.shell": {
    "version": 1,
    "layout": {
      "desktop": { "navigation": "bottom", "project_chat": "left" },
      "mobile": { "navigation": "bottom", "project_chat": "tab" }
    },
    "ontology_view": {
      "initial_type": "supplier",
      "type_descriptions": { "supplier": "Organizations supplying this project." },
      "relationship_labels": { "supplied_by": "is supplied by" }
    },
    "mentions": {
      "node_types": "*",
      "address_principals": true,
      "label_fields": { "supplier": "trading_name", "comment": "body" }
    }
  }
}
```

Desktop navigation accepts `left`, `right`, `bottom`, and `none`. Desktop project chat accepts `left`, `right`, `tab`, and `none`. Mobile navigation accepts `bottom` and `none`, and mobile project chat accepts `tab` and `none`. Rails resize from their inner edge. Project chat requires the project's `std.commentable` trait. Missing or unrecognized placements inherit the corresponding default.

In chat, comments, or replies, type `@` followed by a name, handle, key, or node ID. Choose a result with Enter or a tap. The picker includes readable nodes from the current space. Paste an exact comment or thread ID for a direct lookup, or choose “Search comments and threads” to search discussion text. Set `node_types` to an array of ontology type keys to restrict it, or an empty array to disable it. After selection, a readable name stays in the draft. Sending stores a Markdown link with the stable `plug:node/<id>` destination. The link opens the item in the same space, including after a rename.

Task labels come from `node_types.task.display_name` in the space ontology. Existing Work URLs still open the corresponding task views.

With `address_principals` enabled, selected nodes that compose `std.principal` are explicit recipients of the thread command. They replace the implicit route, or join a recipient explicitly selected in the picker. Repeated mentions address the same principal once. “Plug discussion only” overrides delivery, and setting `address_principals` to false makes mentions references only. The server checks recipient access and controls delivery through the space's subscription rules and provider bindings. An ordinary node link creates no additional recipient.


The Ontology explorer reads the active space schema at `#/admin/ontology`. A link such as `#/admin/ontology?type=supplier` selects a declared type. The optional `ontology_view` section controls the initial type, short descriptions and forward relationship labels. Incoming connections keep the same source-to-target ordering. Type and relationship keys, bounds and field definitions are available on demand. The JSON editor and plan review are accessible through **Review JSON**.
