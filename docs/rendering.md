# Result rendering rules

Applied by `dashboard.js`, not by the model (adapted from the "HTML Response Rendering Skill").

- Every successful tool result with rows gets its own dashboard, in the order produced.
- No dashboard for errors, zero rows or unstructured text; the raw output is shown with a note.
- Each has a title, subtitle, KPI tiles, data-supported alerts, account/region/status breakdowns,
  search and filters (breakdowns only when the column is informative: more than one value and not
  unique on every row), and a horizontally scrolling table with all returned rows and columns.
- LQL is shown once, in the final answer, re-indented in block layout. If the model leaves it out,
  the last successful `run_lql` / `fc_validate_lql` query is added. Result panels do not repeat it.
- Raw output is always kept below the dashboard.
- Values are inserted as text only. Columns that look like secrets are redacted in the dashboard.
- Light theme, no external assets.
