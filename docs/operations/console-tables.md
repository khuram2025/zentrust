# Console table controls

Use a column heading to sort ascending, descending, then return to the original order. The arrow shows the active direction. Use **Columns** to choose fields and **Reset view** to clear the table’s saved sort, column choices and linked filters. On narrow screens, focus the scrollable table and use the arrow keys. Press Tab to reach controls, Enter or Space to activate a button and Escape to close the chooser and return focus.

## Firewall rules

Open **Policy → Firewall rules** or the firewall tab of a network. Search by rule, source, destination or service and combine path and action filters. Sorting changes only the displayed copy. The built-in network default remains pinned. Inherited rules have separate controls. Draft, edit, delete and publish operations continue to use the original rule IDs and saved policy data. Deny and isolation retain precedence.

## Links and preferences

- Sort and column choices are saved per table in this browser. A table view in a link takes precedence without changing local preferences until you make a choice.
- Share the current URL after selecting a view. Searches appear in browser history and shared links. Keep sensitive text out of search fields. A link does not grant access.
- The firewall search uses `ruleSearch`, `rulePath` and `ruleStatus`. Switching rule sets clears these filters. Existing deep links such as `/access-rules`, `/pending-changes` and `/settings?tab=routing` keep their query parameters when redirected.
- Sorting applies to the loaded records. Activity and flow log pagination still comes from the server. The software list can paginate filtered records locally.

## Coverage

| Area | Lists using the common controls |
| --- | --- |
| Policy | Firewall rules and inherited rules, policy objects, rule versions, pending changes, access tests, health checks, health profiles |
| Networks and routing | Networks, members, dedicated addresses, effective access pairs, member health, gateway and client routes, appliance routing table, effective routes, considered routes, automatic approvals, interfaces and HA transit views |
| Devices and users | Device columns and sorting, approvals, setup keys, network keys, user and group lists, access requests, device health history and health by network |
| Monitoring | Activity, flow log, connections, connection reports, peer paths, hourly overview and path history, notifications |
| Administration and self-service | Local access, API tokens, passkeys, network signatures, personal devices and access requests |

The existing Devices sidebar keeps its own search and facet controls. Fixed comparison matrices, inline editors, diagnostic summaries, device detail subtables and software release cards have specialized layouts.

## Verification

From the console directory, run `node e2e/table-controls.cjs` with Chrome and playwright-core available. The in-memory fixture checks keyboard sorting and column selection, row action identity, pinned defaults, filter and column persistence, pagination, reset, legacy URL mapping and page width at 1366 and 390 pixels. Run the controller walkthrough separately to exercise authenticated pages with seeded data.
