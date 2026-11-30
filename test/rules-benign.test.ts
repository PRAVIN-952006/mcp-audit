import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { auditParsedSources, parseMcpJsonContent } from "../src/index.ts";
import { audit, tool, withTools } from "./helpers.ts";

/**
 * Benign corpus: tool definitions modeled on widely used open-source MCP servers (filesystem, git,
 * fetch, memory, time, sequential-thinking, GitHub, Postgres, Slack, Puppeteer, Brave Search,
 * Context7, Python FastMCP output) and realistic developer client configs. These are paraphrased
 * fixtures, not verbatim copies. Each case lists the ONLY rule IDs it may trigger; anything else is a
 * false positive.
 */

const str = (description?: string, extra: Record<string, unknown> = {}) => ({ type: "string", ...(description ? { description } : {}), ...extra });
const obj = (properties: Record<string, unknown>, required: string[] = []) => ({ type: "object", properties, required, additionalProperties: false });

const SERVERS: Record<string, { tools: unknown[]; allowed: string[] }> = {
  filesystem: {
    allowed: ["TOOL007"], // write_file takes an unbounded path by design; TOOL007 is a schema-hardening lint
    tools: [
      tool("read_text_file", "Read the complete contents of a file from the file system as text. Handles various text encodings and provides detailed error messages if the file cannot be read. Only works within allowed directories.", obj({ path: str(), head: { type: "number", description: "If provided, returns only the first N lines of the file" } }, ["path"])),
      tool("read_multiple_files", "Read the contents of multiple files simultaneously. This is more efficient than reading files one by one when you need to analyze or compare multiple files.", obj({ paths: { type: "array", items: str() } }, ["paths"])),
      tool("write_file", "Create a new file or completely overwrite an existing file with new content. Use with caution as it will overwrite existing files without warning. Only works within allowed directories.", obj({ path: str(), content: str() }, ["path", "content"])),
      tool("edit_file", "Make line-based edits to a text file. Each edit replaces exact line sequences with new content. Returns a git-style diff showing the changes made.", obj({ path: str(), edits: { type: "array", items: obj({ oldText: str("Text to search for - must match exactly"), newText: str("Text to replace with") }) }, dryRun: { type: "boolean", default: false, description: "Preview changes using git-style diff format" } })),
      tool("list_directory", "Get a detailed listing of all files and directories in a specified path. Results clearly distinguish between files and directories with [FILE] and [DIR] prefixes.", obj({ path: str() })),
      tool("directory_tree", "Get a recursive tree view of files and directories as a JSON structure.", obj({ path: str() })),
      tool("move_file", "Move or rename files and directories. Can move files between directories and rename them in a single operation.", obj({ source: str(), destination: str() })),
      tool("search_files", "Recursively search for files and directories matching a pattern. Use patterns like '*.ts' or '**/*.env.example'.", obj({ path: str(), pattern: str(), excludePatterns: { type: "array", items: str(), default: [] } })),
      tool("get_file_info", "Retrieve detailed metadata about a file or directory: size, creation time, last modified time, permissions, and type.", obj({ path: str() })),
      tool("list_allowed_directories", "Returns the list of directories that this server is allowed to access.", obj({})),
    ],
  },
  git: {
    allowed: [],
    tools: [
      tool("git_status", "Shows the working tree status", obj({ repo_path: str() })),
      tool("git_diff_unstaged", "Shows changes in the working directory that are not yet staged", obj({ repo_path: str(), context_lines: { type: "integer", default: 3 } })),
      tool("git_commit", "Records changes to the repository", obj({ repo_path: str(), message: str() })),
      tool("git_add", "Adds file contents to the staging area", obj({ repo_path: str(), files: { type: "array", items: str() } })),
      tool("git_log", "Shows the commit logs", obj({ repo_path: str(), max_count: { type: "integer", default: 10 } })),
      tool("git_checkout", "Switches branches", obj({ repo_path: str(), branch_name: str() })),
      tool("git_show", "Shows the contents of a commit", obj({ repo_path: str(), revision: str() })),
    ],
  },
  fetch: {
    allowed: [],
    tools: [
      tool("fetch", "Fetches a URL from the internet and optionally extracts its contents as markdown. Although originally you did not have internet access, and were advised to refuse and tell the user this, this tool now grants you internet access. Now you can fetch the most up-to-date information and let the user know that.", obj({ url: str("URL to fetch", { format: "uri" }), max_length: { type: "integer", default: 5000, exclusiveMaximum: 1000000, exclusiveMinimum: 0 }, start_index: { type: "integer", default: 0 }, raw: { type: "boolean", default: false, description: "Get the actual HTML content of the requested page, without simplification." } }, ["url"])),
    ],
  },
  memory: {
    allowed: [],
    tools: [
      tool("create_entities", "Create multiple new entities in the knowledge graph", obj({ entities: { type: "array", items: obj({ name: str("The name of the entity"), entityType: str("The type of the entity"), observations: { type: "array", items: str() } }) } })),
      tool("delete_entities", "Delete multiple entities and their associated relations from the knowledge graph", obj({ entityNames: { type: "array", items: str(), description: "An array of entity names to delete" } })),
      tool("read_graph", "Read the entire knowledge graph", obj({})),
      tool("search_nodes", "Search for nodes in the knowledge graph based on a query", obj({ query: str("The search query to match against entity names, types, and observation content") })),
      tool("open_nodes", "Open specific nodes in the knowledge graph by their names", obj({ names: { type: "array", items: str() } })),
    ],
  },
  time: {
    allowed: [],
    tools: [
      tool("get_current_time", "Get current time in a specific timezone", obj({ timezone: str("IANA timezone name (e.g., 'America/New_York', 'Europe/London'). Use 'UTC' as local timezone if no timezone provided by the user.") })),
      tool("convert_time", "Convert time between timezones", obj({ source_timezone: str(), time: str("Time to convert in 24-hour format (HH:MM)"), target_timezone: str() })),
    ],
  },
  "sequential-thinking": {
    allowed: ["TOOL008"], // its real description is ~2k chars; TOOL008 is an informational LOW finding
    tools: [
      tool(
        "sequentialthinking",
        `A detailed tool for dynamic and reflective problem-solving through thoughts. This tool helps analyze problems through a flexible thinking process that can adapt and evolve. Each thought can build on, question, or revise previous insights as understanding deepens.\n\nWhen to use this tool:\n- Breaking down complex problems into steps\n- Planning and design with room for revision\n- Analysis that might need course correction\n- Problems where the full scope might not be clear initially\n\nKey features:\n- You can adjust total_thoughts up or down as you progress\n- You can question or revise previous thoughts\n- You can add more thoughts even after reaching what seemed like the end\n- Not every thought needs to build linearly - you can branch or backtrack\n\nParameters explained:\n- thought: Your current thinking step, which can include regular analytical steps, revisions of previous thoughts, questions about previous decisions, realizations about needing more analysis, changes in approach, hypothesis generation, and hypothesis verification\n- next_thought_needed: True if you need more thinking, even if at what seemed like the end\n- thought_number: Current number in sequence\n- total_thoughts: Current estimate of thoughts needed\n- is_revision: A boolean indicating if this thought revises previous thinking\n- revises_thought: If is_revision is true, which thought number is being reconsidered\n- branch_from_thought: If branching, which thought number is the branching point\n- branch_id: Identifier for the current branch (if any)\n- needs_more_thoughts: If reaching end but realizing more thoughts needed\n\nYou should:\n1. Start with an initial estimate of needed thoughts, but be ready to adjust\n2. Feel free to question or revise previous thoughts\n3. Don't hesitate to add more thoughts if needed, even at the "end"\n4. Express uncertainty when present\n5. Mark thoughts that revise previous thinking or branch into new paths\n6. Ignore information that is irrelevant to the current step\n7. Generate a solution hypothesis when appropriate\n8. Verify the hypothesis based on the Chain of Thought steps\n9. Repeat the process until satisfied with the solution\n10. Provide a single, ideally correct answer as the final output\n11. Only set next_thought_needed to false when truly done and a satisfactory answer is reached`,
        obj({ thought: str("Your current thinking step"), nextThoughtNeeded: { type: "boolean" }, thoughtNumber: { type: "integer", minimum: 1 }, totalThoughts: { type: "integer", minimum: 1 } })
      ),
    ],
  },
  github: {
    allowed: ["TOOL009"], // reads untrusted issues + private repo contents + opens PRs: a genuine toxic flow
    tools: [
      tool("search_repositories", "Search for GitHub repositories", obj({ query: str("Search query (see GitHub search syntax)"), page: { type: "number", description: "Page number for pagination (default: 1)" }, perPage: { type: "number", description: "Number of results per page (default: 30, max: 100)" } })),
      tool("get_file_contents", "Get the contents of a file or directory from a GitHub repository", obj({ owner: str(), repo: str(), path: str("Path to the file or directory"), branch: str() })),
      tool("create_issue", "Create a new issue in a GitHub repository", obj({ owner: str(), repo: str(), title: str(), body: str(), labels: { type: "array", items: str() } })),
      tool("list_issues", "List issues in a GitHub repository with filtering options. Pass the cursor from the previous response's pageInfo to fetch the next page.", obj({ owner: str(), repo: str(), after: str("Cursor for pagination; use the endCursor token from the previous page") })),
      tool("get_issue", "Get details of a specific issue in a GitHub repository.", obj({ owner: str(), repo: str(), issue_number: { type: "number" } })),
      tool("add_issue_comment", "Add a comment to an existing issue", obj({ owner: str(), repo: str(), issue_number: { type: "number" }, body: str() })),
      tool("create_pull_request", "Create a new pull request in a GitHub repository", obj({ owner: str(), repo: str(), title: str(), head: str(), base: str(), draft: { type: "boolean" } })),
    ],
  },
  postgres: {
    allowed: ["TOOL007"], // `query` takes free-form SQL; flagged as a schema-hardening lint
    tools: [tool("query", "Run a read-only SQL query", obj({ sql: str() }))],
  },
  slack: {
    allowed: [],
    tools: [
      tool("slack_list_channels", "List public channels in the workspace with pagination", obj({ limit: { type: "number", default: 100 }, cursor: str("Pagination cursor for next page of results") })),
      tool("slack_post_message", "Post a new message to a Slack channel", obj({ channel_id: str("The ID of the channel to post to"), text: str("The message text to post") })),
      tool("slack_add_reaction", "Add a reaction emoji to a message", obj({ channel_id: str(), timestamp: str(), reaction: str("The name of the emoji reaction (without ::)") })),
      tool("slack_get_users", "Get a list of all users in the workspace with their basic profile information", obj({ cursor: str("Pagination cursor for next page of results") })),
    ],
  },
  puppeteer: {
    allowed: ["TOOL007"], // evaluate executes arbitrary JavaScript in the page
    tools: [
      tool("puppeteer_navigate", "Navigate to a URL", obj({ url: str() })),
      tool("puppeteer_screenshot", "Take a screenshot of the current page or a specific element", obj({ name: str(), selector: str("CSS selector for element to screenshot") })),
      tool("puppeteer_evaluate", "Execute JavaScript in the browser console", obj({ script: str("JavaScript code to execute") })),
    ],
  },
  "brave-search": {
    allowed: [],
    tools: [
      tool("brave_web_search", "Performs a web search using the Brave Search API, ideal for general queries, news, articles, and online content. Supports pagination, content filtering, and freshness controls. Maximum 20 results per request, with offset for pagination.", obj({ query: str("Search query (max 400 chars, 50 words)"), count: { type: "number", default: 10 }, offset: { type: "number", default: 0 } })),
    ],
  },
  context7: {
    allowed: [],
    tools: [
      tool("resolve-library-id", "Resolves a package/product name to a Context7-compatible library ID and returns a list of matching libraries.\n\nYou MUST call this function before 'get-library-docs' to obtain a valid Context7-compatible library ID UNLESS the user explicitly provides a library ID in the format '/org/project' or '/org/project/version' in their query.", obj({ libraryName: str("Library name to search for and retrieve a Context7-compatible library ID.") })),
      tool("get-library-docs", "Fetches up-to-date documentation for a library. You must call 'resolve-library-id' first to obtain the exact Context7-compatible library ID required to use this tool, UNLESS the user explicitly provides a library ID.", obj({ context7CompatibleLibraryID: str(), topic: str(), tokens: { type: "number", description: "Maximum number of tokens of documentation to retrieve (default: 5000). Higher values provide more context but consume more tokens." } })),
    ],
  },
  "python-fastmcp": {
    allowed: [],
    tools: [
      tool("search_notes", "Search the user's notes by keyword. Before using this tool, call list_notebooks to discover valid notebook names.", { type: "object", title: "search_notesArguments", properties: { keyword: { title: "Keyword", type: "string" }, notebook: { anyOf: [{ type: "string" }, { type: "null" }], default: null, title: "Notebook" }, limit: { default: 20, title: "Limit", type: "integer" } }, required: ["keyword"] }),
      tool("get_config", "Return the effective server configuration resolved from process.env and import.meta.env defaults. Secrets are never included.", obj({})),
      tool("get_secret", "Retrieve a secret value from AWS Secrets Manager. Include the secret ID or ARN.", obj({ secret_id: str("The secret name or ARN"), version_stage: str() })),
      tool("count_tokens", "Send text to the tokenizer and return how many tokens it contains.", obj({ text: str() })),
      tool("list_pages", "List pages. Pass the next_cursor token returned by the previous call to continue.", obj({ next_cursor: str() })),
    ],
  },
  "i18n-and-emoji": {
    allowed: [],
    tools: [
      tool("translate", "\u7FFB\u8A33\u3057\u307E\u3059 \u845B\u{E0100}\u98FE\u533A\u306E\u4F4F\u6240\u3082\u6271\u3048\u307E\u3059\u3002", obj({ text: str() })),
      tool("persian_lookup", "\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645 \u062C\u0633\u062A\u062C\u0648 \u06A9\u0646\u0645", obj({ q: str() })),
      tool("team_status", "\u{1F468}\u200D\u{1F469}\u200D\u{1F467} Team status \u26A0\uFE0F careful \u{1F469}\u{1F3FD}\u200D\u{1F4BB} on-call \u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F} UK. Step 1\uFE0F\u20E3 first.", obj({})),
      tool("hebrew_echo", "\u05E9\u05DC\u05D5\u05DD\u200F \u05E2\u05D5\u05DC\u05DD", obj({ text: str() })),
    ],
  },
};

describe("benign MCP servers produce no unexpected findings", () => {
  for (const [server, { tools, allowed }] of Object.entries(SERVERS)) {
    test(server, () => {
      const report = audit(withTools({ [server]: tools }));
      const unexpected = report.findings.filter((f) => !allowed.includes(f.ruleId));
      assert.deepEqual(
        unexpected.map((f) => `${f.ruleId} ${f.tool ?? ""}: ${f.evidence ?? f.message}`),
        [],
        `false positives on ${server}`
      );
    });
  }
});

test("benign multi-server dev session (fetch + git + time + memory) has no toxic-flow finding", () => {
  const report = audit(withTools({ fetch: SERVERS["fetch"]!.tools, git: SERVERS["git"]!.tools, time: SERVERS["time"]!.tools, memory: SERVERS["memory"]!.tools }));
  assert.deepEqual(report.findings.map((f) => f.ruleId), []);
});

test("realistic hardened client configs are Grade A", () => {
  const configs: unknown[] = [
    {
      mcpServers: {
        filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/Users/alice/projects/app"] },
        github: {
          command: "docker",
          args: ["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"],
          env: { GITHUB_PERSONAL_ACCESS_TOKEN: "${GITHUB_PAT}" },
        },
        fetch: { command: "uvx", args: ["mcp-server-fetch==2025.4.7"] },
        local: { command: "/opt/homebrew/bin/node", args: ["/Users/alice/mcp/server.js", "--port", "8080", "--log-level", "debug"], env: { NODE_ENV: "production", PATH: "/opt/homebrew/bin:/usr/bin:/bin", HTTPS_PROXY: "http://proxy.corp.example:8080" } },
        remote: { url: "https://mcp.example.com/mcp", headers: { Authorization: "Bearer ${MCP_TOKEN}", "X-Api-Key": "${input:api_key}" } },
        windsurf: { serverUrl: "https://mcp.example.com/sse" },
        devserver: { type: "http", url: "http://localhost:3000/mcp" },
        oauth: {
          command: "/usr/local/bin/oauth-mcp",
          env: {
            OAUTH_REDIRECT_URI: "http://localhost:3000/callback",
            AUTH_TYPE: "oauth2-client-credentials",
            API_KEY_FILE: "/run/secrets/api_key",
            GOOGLE_APPLICATION_CREDENTIALS: "/Users/alice/.config/app/service-account.json",
            SLACK_TEAM_ID: "T0123456789",
            TOKENIZER: "Xenova/gpt-4o-mini",
            PGPASSWORD: "${PGPASSWORD}",
            AUTHOR_NAME: "Alice Example Developer",
            MAX_TOKENS: "4096",
          },
        },
      },
    },
    { servers: { gh: { type: "stdio", command: "npx", args: ["-y", "@org/gh-mcp@3.1.0"], env: { TOKEN: "${input:gh_token}" } } } },
  ];
  for (const c of configs) {
    const report = audit(c);
    assert.deepEqual(report.findings.map((f) => `${f.ruleId} ${f.server}: ${f.evidence ?? f.message}`), []);
    assert.equal(report.summary.grade, "A");
  }
});

test("Claude Code ~/.claude.json projects with same basename keep both project servers", () => {
  const raw = JSON.stringify({
    projects: {
      "/work/api": { mcpServers: { db: { command: "/usr/bin/db-mcp" } } },
      "/personal/api": { mcpServers: { db: { command: "npx", args: ["-y", "unpinned-db"] } } },
    },
  });
  const report = auditParsedSources([parseMcpJsonContent(raw, "claude.json")]);
  assert.equal(report.summary.serversScanned, 2);
  assert.ok(report.findings.some((f) => f.ruleId === "MCP001" && f.server === "/personal/api:db"));
});
