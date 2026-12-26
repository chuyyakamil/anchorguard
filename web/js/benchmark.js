// Renders benchmark-data.json into the corpus section.

const REPO_BASE = "https://github.com/";
const fmt = new Intl.NumberFormat("en-US");

function cell(tag, text, className) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

function link(href, text) {
  const a = cell("a", text);
  a.href = href;
  a.rel = "noopener";
  return a;
}

function topRules(rules) {
  return Object.entries(rules)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 3)
    .map(([id, n]) => `${id} ×${n}`)
    .join(", ");
}

function repoRow(repo) {
  const tr = document.createElement("tr");
  const name = cell("th");
  name.scope = "row";
  name.append(link(REPO_BASE + repo.repo, repo.repo));
  const sha = cell("td", undefined, "mono");
  sha.append(link(`${REPO_BASE}${repo.repo}/tree/${repo.commit_full}`, repo.commit));
  tr.append(
    name,
    sha,
    cell("td", fmt.format(repo.rs_files), "num"),
    cell("td", fmt.format(repo.rs_lines), "num"),
    cell("td", fmt.format(Math.round(repo.median_ms)), "num"),
    cell("td", fmt.format(repo.critical), "num"),
    cell("td", fmt.format(repo.high), "num"),
    cell("td", topRules(repo.rules), "mono"),
    cell("td", repo.note, "note"),
  );
  return tr;
}

function totalRow(t) {
  const tr = document.createElement("tr");
  const name = cell("th", `${t.repos} repositories`);
  name.scope = "row";
  tr.append(
    name,
    cell("td"),
    cell("td", fmt.format(t.rs_files), "num"),
    cell("td", fmt.format(t.rs_lines), "num"),
    cell("td", fmt.format(Math.round(t.sum_median_ms)), "num"),
    cell("td", fmt.format(t.critical), "num"),
    cell("td", fmt.format(t.high), "num"),
    cell("td"),
    cell("td", "No medium or low column: no rule has those severities.", "note"),
  );
  return tr;
}

function triageRow([rule, c]) {
  const tr = document.createElement("tr");
  const name = cell("th", rule, "mono");
  name.scope = "row";
  tr.append(
    name,
    cell("td", c.reviewed, "num"),
    cell("td", c.guarded ?? 0, "num"),
    cell("td", c.not_needed ?? 0, "num"),
    cell("td", c.review ?? 0, "num"),
    cell("td", c.still_reported, "num"),
  );
  return tr;
}

async function renderBenchmark() {
  const body = document.querySelector("#corpus-body");
  if (!body) return;
  try {
    const res = await fetch(new URL("../benchmark-data.json", import.meta.url));
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    body.replaceChildren(...data.repos.map(repoRow));
    document.querySelector("#corpus-foot").replaceChildren(totalRow(data.totals));
    document.querySelector("#triage-body").replaceChildren(
      ...Object.entries(data.triage.by_rule).map(triageRow),
    );
  } catch (error) {
    const td = cell("td", `Could not load benchmark-data.json (${error.message}). Reload the page, or read BENCHMARK.md in the repository.`);
    td.colSpan = 9;
    const tr = document.createElement("tr");
    tr.append(td);
    body.replaceChildren(tr);
  }
}

renderBenchmark();
