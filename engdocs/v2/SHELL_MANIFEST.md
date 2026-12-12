# Configure the Plug shell with JSON

Use [Building UIs for Plug graphs](GRAPH_UI.md) to choose the first view, decide which behavior belongs in the space, and check the result on desktop and phone.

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

**Schema overview** lists every type and one row per declared relationship. It can be opened directly at `#/admin/ontology?overview=1`. A wildcard stays a single selector. Expanding a trait shows the types that compose it. In a type view, the source always appears first. Browser Back restores the previous type and direction. Use `direction=to` or `direction=from` to share a particular direction.

### Reading the ontology

The design starts with a question a reader can check against the document. For example, in BuildBetter a Task can have a Human or Agent owner. The outgoing limit applies to that Task across both choices. In the wedding schema a Requirement leads to a Fulfillment, then a Quote Revision, then a Vendor. The overview shows the relationship names along that path. Its counts refer to declarations. Plugin implementations can supply additional fields and enforce record-level conditions.

Tufte's discussion of graphical excellence and Anscombe's plots informed the decision to put labels and limits next to the relationship they qualify. Shneiderman's overview, filtering, details-on-demand and history tasks informed the schema index, search, disclosures and Back behavior. Munzner's separation of task and encoding motivated checking ownership lookup and path following as separate tasks. [Tufte, *The Visual Display of Quantitative Information*, pp. 13–14](https://www.edwardtufte.com/book/the-visual-display-of-quantitative-information/) · [Shneiderman, *The Eyes Have It*](https://www.cs.umd.edu/~ben/papers/Shneiderman1996eyes.pdf) · [Munzner, *Visualization Analysis and Design*](https://www.cs.ubc.ca/~tmm/vadbook/)

The strongest case for a node-link map is finding a path across several unfamiliar types. Ghoniem, Fekete and Castagliola found an advantage for path finding in their study of undirected graphs. Their experiment did not compare Plug's labeled relationship rows or measure phone use. The explorer pairs a searchable overview with a focused type view. A human study could compare that design with a labeled map using the Task owner limit and the three-hop wedding path, measuring correct answers and time separately. [Ghoniem et al., *A Comparison of the Readability of Graphs Using Node-Link and Matrix-Based Representations*](https://doi.org/10.1109/INFVIS.2004.1)
