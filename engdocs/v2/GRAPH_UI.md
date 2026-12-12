# Building UIs for Plug graphs

Design for someone opening a space after a week away. From the first screen they should be able to tell **what needs them, what changed, and who is handling the rest**. From the next action they should know what will happen, who will hear about it, and where to find the result.

Use this guide for the shell, plugin views, generated forms and embedded surfaces. It sets design defaults and acceptance checks for new work.

## Principles

- **Start with the person's next decision.** Give routine coordination to authorized agents. Let people see the result and intervene.
- **Use the graph as evidence.** A space supplies the vocabulary, relationships and rules. Show which records support a claim and how fresh they are.
- **Reveal detail when it helps.** Start with a useful summary. Let people follow a relationship, inspect the evidence and come back without losing their place.
- **Make consequences explicit.** A preview may shorten a title when the full value is one tap away. Before a commitment, show the full choice, recipient and consequence, even on the narrowest screen.
- **Solve common problems once.** Builders own fit, accessibility, recovery and consistent behavior across views. Turn recurring feedback into a shared default and a regression test.

## Before drawing a screen

Complete this sentence from the customer's brief and the graph. **When [role] opens [view], they need to [action] because [reason]. Afterward they should see [result].** Split unrelated jobs into separate views.

1. Inspect the active space as the intended user. Read the ontology, shell manifest, available plugins, existing views and a few authorized records. Follow one real relationship through to a recorded result. Check what a second role can see.
2. Pick the smallest useful first screen. Give the urgent question the most space, put the evidence for answering it nearby and leave history and configuration one step away.
3. Ask only about an unresolved business choice that changes the outcome. For example, “We can shortlist the vendor and leave payment for a separate approval. Should choosing the vendor also authorize a deposit?” Check existing policy first. Record the answer in the space's configuration or policy so the next view inherits it. Never infer consent or a recipient from a label.

| Person returning to the space | First screen | One step deeper |
| --- | --- | --- |
| Engineering lead juggling several projects | Decisions needing the lead, then blocked or changed projects with owner and last update | Open a project for its summary, milestone progress, subprojects and manager conversation. Put the full board on Tasks. |
| Couple delegating wedding planning | Choices due and recent work recorded by the planning agent | Compare quotes for one requirement. Follow a quote to its vendor or ask the planner. Keep the sourcing pipeline out of the couple's daily view. |

If the graph supplies neither a workflow nor a clear priority, start with a searchable list of named records and their details. Offer sorting on meaningful fields. Inventing a queue, a health score, or a due date creates work for the customer.

## Let the graph set the vocabulary and behavior

| Decision | Source of truth |
| --- | --- |
| What a record is called, what fields it has, how it relates to others | The active ontology's display names, field schemas, composed traits and edge declarations. Use the same terms in navigation, search, create, filters, details and phone views. |
| What the user can do | Current state, declared transitions, permissions, policy and discovered capabilities. The server validates each write. If a plugin disappears, keep the base view usable. |
| Where navigation and project chat live, which types can be mentioned, how relationships are labeled | The versioned `plugins["plug.shell"]` manifest. Use the [supported settings and fallbacks](SHELL_MANIFEST.md). Test a second layout. |
| Which records a view presents | The selected space, scope and surface definition. Reuse a [declarative renderer](../../web/plug-shell/src/surfaces/DeclarativeRenderer.tsx) where its behavior fits. Use a plugin or scoped bundle for a distinct job. |

Verify the renderer actually understands the domain. For example, the built-in [Timeline](../../web/plug-shell/src/surfaces/Reviews.tsx) reads releases and milestones. Pointing it at an event type cannot produce a wedding schedule. A space without projects should still have a way to reach its records. Keep customer names, IDs, provider logic and workflow assumptions out of shared controls.

**Lead with names.** Use “Task” everywhere a space calls the type Task. Show “Bug” when the subtype changes how someone handles it. Drop a redundant “Task” chip. Describe a dependency as “Waiting for venue confirmation” and link to the blocker. Spell out unfamiliar terms. Keep opaque IDs, imported keys, hashes and raw JSON available in references or details. Preserve stable links through renames.

## Match the view to the question

| The person asks | Show first | Make it easy to verify |
| --- | --- | --- |
| Where do things stand? | A short status update, author, freshness, blocker and next step. Show milestones with a labeled count such as “4 of 7 delivered”. | Open the records behind the count. State whether it includes children. Only show an ETA when supported by the data. |
| What can move forward? | A board when records share an ordered workflow. A sortable list when people need to scan or compare many records. | Offer only valid moves. Explain what blocks the next step. Switching views preserves scope, filters and selection. |
| Which option should I choose? | A comparison with the same criteria, units and time period for each option. Highlight the differences that affect the choice. | Distinguish “price unknown” from “included”. Link each figure to the quote or record it came from. |
| What needs me? | Eligible decisions, highest priority first, oldest request first within each priority. Put unknown values last. | Apply search, scope and priority consistently. Distinguish waiting on others, proceeding without a decision, and closed without an answer. Give each a path forward. |
| What is blocking this? | A named blocker on the record, then a focused dependency graph with the selected item and its neighbors. | Label direction in words. Offer a readable list, pan, zoom and Fit. On a phone start at a legible scale or in the list. Let users scroll past the canvas. |
| What changed? | A sentence with actor, verb, named object and time. For example, “Mira confirmed the venue booking 12 minutes ago.” | Filter by record, actor and update kinds from the graph. Expand for before/after values, exact time and revision. |
| How does this graph work? | A searchable overview and one type's incoming and outgoing relationships. | Keep source → verb → target order. Put limits beside the relationship. Support following a path and returning with selection, direction and focus intact. |

Keep schema rules, actual records and permission to act distinct. “A Task can have **up to one owner in total**, a person or an agent” says nothing about whether this task has an owner. Group relationships that apply to any type. For a self-link, name the roles in both directions, for example “Deleting the child removes this link. Deleting the parent is blocked while children are linked.” Derive both consequences from the declared policies.

## Make a decision possible without a briefing

Write two or three sentences that explain the situation, why a choice is needed now, and what each outcome changes. Put any recommendation and its reasoning beside the choices. Include the requester, scope and supporting evidence on the screen where the person can respond.

> **Where should we hold dinner?** The garden hold expires Friday and costs $400 extra. The planner recommends the indoor room because it fits everyone at the quoted price. Choosing a room tells the planner which one to reserve.

- Match the control to the response schema. A choice between venues needs named options. Support text, single choice, multiple choices, notes and attachments where allowed. A recommendation or schema default never selects an answer for the user.
- Keep frequent actions visible. For a binary approval, show **Approve** and **Deny** directly. Use the shell's `destructive-outline` for Deny. For a long answer, use a short **Review & confirm** button and show the full selection, note, files and recipients in a bounded popover or sheet.
- Keep **Ask agent**, **Skip**, **Deny**, **Dismiss** and **Approve** distinct. Dismissal closes the request without approval. A completed task alone says nothing about consent. When allowed, offer a filtered bulk dismissal with the exact count, reasons and scope. Preserve the audit trail. If the question changes, invalidate stale consent and explain what changed.
- Acknowledge the click immediately. Prevent duplicate sends. After the server records the answer, advance within the current filter and move focus and scroll to the next question's heading. Use a short smooth scroll unless reduced motion is requested. On an uncertain result, check what was recorded before offering retry.

## Make people, agents and delivery legible

- Reuse [avatars](../../web/plug-shell/src/components/Avatar.tsx) in lists, pickers, history, chat and receipts. People use circles, agents rounded squares. Supply a readable name and accessible agent identity. Disambiguate two “Coordinators” by project, role or workspace. Announce the picker's current selection. Omit the redundant self-profile beside a personal chat input.
- Resolve the responsible agent from the graph. Show the actual recipient, channel and reply location **before** sending. For example, “Wakes the venue coordinator via Paseo. Replies appear here.” Let the sender choose another eligible recipient or Plug-only discussion. If routing is uncertain, say so and preserve the draft.
- Let `@` find permitted records in this space. Ordinary references link to details. When addressing is enabled, principal mentions can change recipients. Show the resulting list, deduplicate it and respect the explicit delivery override. Server rules own delivery. Distinguish saved, queued, read, replied and failed using recorded evidence.
- Keep the conversation beside its subject. Read oldest to newest, group replies under their parent at one indent and compose inline. Keep separate drafts and files per thread, reply and decision. Accept paste, drop and file selection. Show queued files with remove and retry controls. Opening a reference and coming back must preserve the draft.

## Make the layout predictable

Reuse the shell's [tokens](../../web/plug-shell/src/index.css) and [controls](../../web/plug-shell/src/components/ui). Use type weight, alignment and whitespace to give the main question priority. Reserve color for actions and meaningful states, with a second cue in words or shape. Remove decorative left stripes, sparkles, repeated headings and badges that add no information. A count of zero should be quiet.

| Area | Plug defaults |
| --- | --- |
| Pages and panels | Apply padding at one level. Align headings, filters and content. Board, graph and activity use 12 px phone and 20 px desktop side gutters, including nested tabs. Keep the chat composer inset 16 px on both sides. |
| Navigation | In a project tree, expand subprojects and milestones in place. Cap the name indent and keep the avatar stack just before the trailing **⋯** menu. Line up menus across rows. Support keyboard navigation and resizing from the inside edge. Restore preferred widths when space returns. Phone chat gets a full-width tab when enabled. |
| Board | Honor the declared state order. The desktop column token is 296 px. Reserve two lines at 13 px for titles, with an ellipsis on line two and the full title in details. Keep short and long titles the same height. Protect priority, owner and footer. Dense columns scroll vertically. Only the board scrolls sideways. |
| Details and overlays | Wrap prose and long tokens. Constrain menus to the available viewport. Keep actions visible above the keyboard and safe area. The top dialog owns focus and has an opaque surface. Escape closes one layer and returns focus. |
| Feedback | Keep routine success messages out of the reading path. Use a bounded, scrollable and dismissible stack at the lower right above persistent controls. Keep actionable failures near the affected control. |

Use a 4 px spacing rhythm and aim for 44 px touch targets. Preserve a visible keyboard focus ring, accessible names and a keyboard alternative to drag. Quiet scrollbars still need a clear cue that more content exists. Check both themes.

## Finish the workflow

- **Create in context.** Carry the selected parent and scope into creation. Let people find, edit, reorder, move and retire records where policy permits. Preview a move's destination and any change in inherited responsibility. Offer Undo only when the change can actually be reversed.
- **Protect history.** Offer archive and restore for reversible closure. Separate permanent deletion, show what moves, what disappears and what blocks it. Require explicit confirmation of discussion loss. Validate the whole move before deleting. Use one atomic operation where supported.
- **Show zero only after a successful, authorized read.** Show “No matches” with **Clear filters** for a filtered result. For an empty space, offer a first action. If access expires, offer sign-in and return to the same view. Never pair a failed read with “No messages yet”. Explain what failed and how to recover. Keep technical diagnostics in details.
- **Keep the screen usable while data changes.** Load the visible slice first, batch related reads and fetch expensive history on demand. Keep the last authorized result visible during a transient refresh, mark stale data and preserve local edits. Clear inaccessible data on access loss or a change of space or identity.
- **Make automation inspectable.** Show the triggering change, scope, recipient and delivery result. Let the user preview a match, including inherited routes, before enabling a rule.

## Before showing a customer

Run the relevant rows on the actual surface. Start with the [shell demo](../../web/plug-shell/src/api/demoData.ts) for layout. Then enter a signed-in test space through normal navigation, find the installed view without a direct link and verify permissions, persistence and delivery. Use disposable data for writes.

| Try to break it | Passing behavior |
| --- | --- |
| Give a fresh reader one actual job without a tour. | They can name the next action, its consequence and the recipient. They can tell what is still waiting. Record any point where they need an explanation. |
| Change the vocabulary, remove an optional provider, switch roles and open a second space with different relationships. | Labels, choices and navigation follow the active graph. No stale recipient, unauthorized data or irrelevant actions appear. |
| Try 320 and 390 px phones, a narrow desktop with both rails, a wide desktop and 200% zoom. Use long unbroken names, duplicate agents, deep nesting and 13 cards in one column. | Compare each card's **bounds to its column**. A card can have zero internal overflow and still be wider than its parent. Scroll to the final footer. Check the host frame as well as its contents. |
| Inspect the same view globally, in a project and embedded where supported. Open the longest menu or confirmation with keyboard and touch. | Gutters match. Focus, full choices and actions stay visible. Back, Cancel and Escape preserve the right context. |
| Compare an empty result, a filtered result, a failed request and an expired session. | Each has a distinct explanation and an appropriate next step. After recovery, the person can resume in the correct space. |
| Draft a reply, follow a link, trigger an unrelated update, then return. Submit twice on a slow connection and refresh. | Draft and position survive incidental changes. A committed action appears once. A failed one has a recovery path. Deliberate advancement starts at the next heading. |

**Review note.** “As [role] in [space], I could find [action], predict [consequence] and verify [result] after returning or reloading. I tested [hardest case] on phone and desktop. I couldn't verify [gap].” Attach both captures to the change under review. Browser checks establish fit and behavior. A fresh internal reviewer can check comprehension. Before calling it live, verify the served version and repeat the entry path with a normal refresh.

**When one customer finds a problem**, check every place that uses the same pattern. Fix shared behavior in the control or renderer and add the smallest regression case that exposes the failure. Put a space-specific preference in its manifest or ontology. Put a rule about who can act or what counts as approval in the enforcing policy. Recheck a second graph before asking another customer to review the same issue.
