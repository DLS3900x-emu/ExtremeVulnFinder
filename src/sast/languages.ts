/**
 * Language-aware taint catalogs.
 *
 * Each language declares:
 *  - function signature patterns (with named capture `name` + `params`)
 *  - taint SOURCES  (untrusted input entry points)
 *  - SINKS          (dangerous operations, classified by vulnerability)
 *  - SANITIZERS     (calls that neutralise taint)
 *
 * The interprocedural engine consumes these to build a call graph and
 * propagate taint across function boundaries — not just line-local regex.
 */

export interface SinkRule {
  /** Regex matched against a single logical line inside a function body. */
  pattern: RegExp;
  kind: 'sqli' | 'rce' | 'pathtrav' | 'xss' | 'deserialization' | 'ssrf' | 'ldap' | 'xpath' | 'openredirect' | 'ssti';
  /** 1-based capture group holding the dangerous argument expression, if any. */
  argGroup?: number;
  note?: string;
}

export interface LanguageSpec {
  id: string;
  label: string;
  extensions: string[];
  /** Extract function units. Capture `name` and `params`. */
  functionPatterns: RegExp[];
  /** Body terminator strategy. */
  body: 'braces' | 'indent';
  /**
   * How parameters declare their identifier.
   *  - 'name-first': `x`, `$x`, `a int`, `a: i32`  (JS, Python, PHP, Go, Rust)
   *  - 'type-first': `String id`, `int a`, `char *buf`  (Java, C#, C, C++)
   */
  paramsStyle?: 'name-first' | 'type-first';
  /** Lines matching these are skipped as comment/string noise when scanning sinks. */
  lineComment: RegExp;
  sourcePatterns: RegExp[];
  sanitizers: RegExp[];
  sinks: SinkRule[];
  /** Direct dangerous sinks that need no taint (e.g. eval with literal-ish content still suspicious is skipped). */
  secretsHint?: boolean;
}

const JS_SINKS: SinkRule[] = [
  { pattern: /\b(?:db|knex|sequelize|pool|client|connection|conn)\s*\.\s*(?:query|execute|raw|all|run|get|prepare)\s*\(\s*([^)]*)/i, kind: 'sqli', argGroup: 1 },
  { pattern: /\bquery\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)/, kind: 'sqli', argGroup: 0 },
  { pattern: /\b(?:child_process\s*\.\s*)?(?:exec|execSync|spawn|spawnSync)\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\beval\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\bnew\s+Function\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\bfs\s*\.\s*(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|open|openSync)\s*\(\s*([^,)]*)/, kind: 'pathtrav', argGroup: 1 },
  { pattern: /\.(?:innerHTML|outerHTML)\s*=\s*([^;]+)/, kind: 'xss', argGroup: 1 },
  { pattern: /\b(?:document\s*\.\s*write|insertAdjacentHTML)\s*\(\s*([^)]*)/, kind: 'xss', argGroup: 1 },
  { pattern: /\b(?:res|response)\s*\.\s*send\s*\(\s*([^)]*)/, kind: 'xss', argGroup: 1, note: 'unencoded HTML response' },
  { pattern: /\b(?:fetch|axios(?:\.\w+)?|got|request)\s*\(\s*([^,)]*)/, kind: 'ssrf', argGroup: 1 },
  { pattern: /\bunserialize\s*\(\s*([^)]*)/, kind: 'deserialization', argGroup: 1 },
];

const JS_SOURCES = [
  /\breq(?:uest)?\s*\.\s*(?:query|body|params|headers|cookies)\b/,
  /\breq(?:uest)?\s*\.\s*(?:query|body|params)\s*\.\s*(\w+)/,
  /\brequest\s*\.\s*(?:query|body|params)\b/,
  /\b(?:ctx|context)\s*\.\s*(?:query|request\s*\.\s*body|params)\b/,
  /\blocation\s*\.\s*(?:search|hash|href)\b/,
  /\bdocument\s*\.\s*(?:URL|location|referrer|cookie)\b/,
  /\bwindow\s*\.\s*name\b/,
  /\bprocess\s*\.\s*argv\b/,
  /\b(?:event|e)\s*\.\s*(?:target|currentTarget)\b/,
  /\bJSON\s*\.\s*parse\s*\(\s*(?:req|request)/,
  /\b(?:query|body|params|input|payload)\s*\.\s*\w+\s*(?:\|\||\?\?)/,
];

const JS_SANITIZERS = [
  /\bNumber\s*\(/,
  /\bparseInt\s*\(/,
  /\bparseFloat\s*\(/,
  /\bBoolean\s*\(/,
  /\bencodeURIComponent\s*\(/,
  /\bencodeURI\s*\(/,
  /\bescape(?:Html|HTML)?\s*\(/,
  /\bsanitize(?:Html|HTML)?\s*\(/,
  /\bDOMPurify\s*\.\s*sanitize\s*\(/,
  /\bvalidator\s*\.\s*(?:escape|isInt|isUUID|isEmail|normalizeEmail)\s*\(/,
  /\bcreateHash|\brandomUUID|\bparseFloat/,
  /\bpath\s*\.\s*(?:basename|normalize)\s*\(/,
];

export const JS_TS: LanguageSpec = {
  id: 'javascript',
  label: 'JavaScript / TypeScript',
  extensions: ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx'],
  body: 'braces',
  functionPatterns: [
    /(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(?<name>[A-Za-z_$][\w$]*)\s*\((?<params>[^)]*)\)/,
    /(?:export\s+)?(?:const|let|var)\s+(?<name>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\((?<params>[^)]*)\)\s*=>/,
    /(?:export\s+)?(?:const|let|var)\s+(?<name>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\((?<params>[^)]*)\)/,
    /^\s*(?:public|private|protected|static|async|get|set|\s)*\s*(?<name>[A-Za-z_$][\w$]*)\s*\((?<params>[^)]*)\)\s*(?::\s*[^{;]+)?\{/,
  ],
  lineComment: /^\s*(?:\/\/|\*|\/\*)/,
  sourcePatterns: JS_SOURCES,
  sanitizers: JS_SANITIZERS,
  sinks: JS_SINKS,
};

const PY_SINKS: SinkRule[] = [
  { pattern: /\.\s*(?:execute|executemany)\s*\(\s*([^)]*)/, kind: 'sqli', argGroup: 1 },
  { pattern: /\bcursor\s*\.\s*execute\s*\(\s*f?["'][^"']*\{?\s*\+|\bcursor\s*\.\s*execute\s*\(\s*f?["']?.*%/i, kind: 'sqli', argGroup: 0 },
  { pattern: /\bsqlalchemy\s*\.\s*text\s*\(\s*(?:f["']|[^)]*\+)/, kind: 'sqli', argGroup: 0 },
  { pattern: /\b(?:os\s*\.\s*system|os\s*\.\s*popen|subprocess\s*\.\s*(?:call|run|Popen|check_output)|commands\s*\.\s*getoutput)\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\beval\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\bexec\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\b(?:open|io\s*\.\s*open)\s*\(\s*([^,)]*)/, kind: 'pathtrav', argGroup: 1 },
  { pattern: /\b(?:pickle|cpickle|dill|marshal)\s*\.\s*loads?\s*\(\s*([^)]*)/, kind: 'deserialization', argGroup: 1 },
  { pattern: /\byaml\s*\.\s*load\s*\(\s*([^,)]*)/, kind: 'deserialization', argGroup: 1, note: 'use safe_load' },
  { pattern: /\brequests\s*\.\s*(?:get|post|put|delete|head|patch)\s*\(\s*([^,)]*)/, kind: 'ssrf', argGroup: 1 },
  { pattern: /\b(?:render_template_string|Template)\s*\(\s*([^)]*)/, kind: 'ssti', argGroup: 1 },
  { pattern: /\b(?:return|Response|make_response)\s*\(\s*f["']<[^"']*\{/, kind: 'xss', argGroup: 0 },
  { pattern: /\bredirect\s*\(\s*([^)]*)/, kind: 'openredirect', argGroup: 1 },
  { pattern: /\b(?:ldap|conn)\s*\.\s*search\s*\(\s*([^,)]*)/, kind: 'ldap', argGroup: 1 },
];

const PY_SOURCES = [
  /\brequest\s*\.\s*(?:args|form|values|json|data|files|cookies|headers)\b/,
  /\brequest\s*\.\s*(?:GET|POST|COOKIES|META)\b/,
  /\bself\s*\.\s*request\s*\.\s*(?:GET|POST|body|query_params)\b/,
  /\b(?:input|raw_input)\s*\(/,
  /\bsys\s*\.\s*argv\b/,
  /\bos\s*\.\s*environ\b/,
  /\bflask\s*\.\s*request\b/,
  /\b(?:query_params|request_body|request\.query)\b/,
];

const PY_SANITIZERS = [
  /\bint\s*\(/,
  /\bfloat\s*\(/,
  /\bbool\s*\(/,
  /\bhtml\s*\.\s*escape\s*\(/,
  /\bmarkupsafe\s*\.\s*escape\s*\(/,
  /\bwerkzeug\s*\.\s*utils\s*\.\s*escape\s*\(/,
  /\bquote\s*\(/,
  /\bshlex\s*\.\s*quote\s*\(/,
  /\bos\s*\.\s*path\s*\.\s*(?:basename|normpath|abspath)\s*\(/,
  /\bsafe_load\s*\(/,
  /\buuid\s*\.\s*UUID\s*\(/,
  /\bsecure_filename\s*\(/,
];

export const PYTHON: LanguageSpec = {
  id: 'python',
  label: 'Python',
  extensions: ['.py', '.pyw'],
  body: 'indent',
  functionPatterns: [
    /^(?<indent>\s*)(?:async\s+)?def\s+(?<name>[A-Za-z_]\w*)\s*\((?<params>[^)]*)\)\s*(?:->\s*[^:]+)?:/,
  ],
  lineComment: /^\s*#/,
  sourcePatterns: PY_SOURCES,
  sanitizers: PY_SANITIZERS,
  sinks: PY_SINKS,
};

const PHP_SINKS: SinkRule[] = [
  { pattern: /\b(?:mysqli?_query|pg_query|PDO\s*::\s*query|->query|\$wpdb->query)\s*\(\s*([^)]*)/i, kind: 'sqli', argGroup: 1 },
  { pattern: /\b(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(\s*([^)]*)/i, kind: 'rce', argGroup: 1 },
  { pattern: /\b(?:eval|assert|create_function)\s*\(\s*([^)]*)/i, kind: 'rce', argGroup: 1 },
  { pattern: /\b(?:include|include_once|require|require_once)\s*\(?\s*([^;)]*)/i, kind: 'pathtrav', argGroup: 1, note: 'local file inclusion' },
  { pattern: /\b(?:file_get_contents|fopen|readfile|unlink|file_put_contents)\s*\(\s*([^,)]*)/i, kind: 'pathtrav', argGroup: 1 },
  { pattern: /\bunserialize\s*\(\s*([^)]*)/i, kind: 'deserialization', argGroup: 1 },
  { pattern: /\b(?:curl_exec|file_get_contents)\s*\(\s*([^)]*)/i, kind: 'ssrf', argGroup: 1 },
  { pattern: /\becho\s+([^;]+)/i, kind: 'xss', argGroup: 1 },
  { pattern: /\bheader\s*\(\s*["']Location:\s*([^"']*)/i, kind: 'openredirect', argGroup: 1 },
];

const PHP_SOURCES = [
  /\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/,
  /\bphp:\/\/input\b/,
  /\bfile_get_contents\s*\(\s*["']php:\/\/input/,
  /\$argv\b|\$argc\b/,
];

const PHP_SANITIZERS = [
  /\bintval\s*\(/i,
  /\bfloatval\s*\(/i,
  /\bhtmlspecialchars\s*\(/i,
  /\bhtmlentities\s*\(/i,
  /\b(?:strip_tags|addslashes|mysqli_real_escape_string|pg_escape_string|filter_var)\s*\(/i,
  /\bbasename\s*\(/i,
  /\brealpath\s*\(/i,
  /\bin_array\s*\(/i,
];

export const PHP: LanguageSpec = {
  id: 'php',
  label: 'PHP',
  extensions: ['.php', '.phtml', '.php5'],
  body: 'braces',
  functionPatterns: [/(?:public|private|protected|static|final|abstract|\s)*(?:function)\s+(?<name>[A-Za-z_]\w*)\s*\((?<params>[^)]*)\)\s*(?::\s*[^{]+)?\{/i],
  lineComment: /^\s*(?:\/\/|#|\*|\/\*)/,
  sourcePatterns: PHP_SOURCES,
  sanitizers: PHP_SANITIZERS,
  sinks: PHP_SINKS,
};

const JAVA_SINKS: SinkRule[] = [
  { pattern: /\.\s*(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\s*\(\s*([^)]*)/, kind: 'sqli', argGroup: 1 },
  { pattern: /\b(?:Statement|PreparedStatement)\b[^;]*\+/, kind: 'sqli', argGroup: 0 },
  { pattern: /\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\bProcessBuilder\s*\([^)]*\)/, kind: 'rce', argGroup: 0 },
  { pattern: /\bnew\s+(?:FileInputStream|FileReader|File|Files\s*\.\s*readAllBytes)\s*\(\s*([^)]*)/, kind: 'pathtrav', argGroup: 1 },
  { pattern: /\b(?:ObjectInputStream|XMLDecoder|readObject)\b[^;]*/, kind: 'deserialization', argGroup: 0 },
  { pattern: /\bnew\s+URL\s*\(\s*([^)]*)/, kind: 'ssrf', argGroup: 1 },
  { pattern: /\.\s*setAttribute\s*\(\s*([^)]*)/, kind: 'xss', argGroup: 1, note: 'verify HTML attribute sink' },
  { pattern: /\bgetWriter\s*\(\s*\)\s*\.\s*(?:print|write|println)\s*\(\s*([^)]*)/, kind: 'xss', argGroup: 1 },
  { pattern: /\bsendRedirect\s*\(\s*([^)]*)/, kind: 'openredirect', argGroup: 1 },
];

const JAVA_SOURCES = [
  /\brequest\s*\.\s*get(?:Parameter|Header|QueryString|Cookies|InputStream|Reader)\b/,
  /\bgetParameter(?:Values|Map)?\s*\(/,
  /\bSystem\s*\.\s*getenv\b/,
  /\bargs\[\d+\]/,
];

const JAVA_SANITIZERS = [
  /\bInteger\s*\.\s*parseInt\s*\(/,
  /\bLong\s*\.\s*parseLong\s*\(/,
  /\bUUID\s*\.\s*fromString\s*\(/,
  /\bESAPI\s*\.\s*encoder/,
  /\bStringEscapeUtils\s*\.\s*escape/,
  /\bEncode\s*\.\s*forHtml\s*\(/,
  /\bPaths\s*\.\s*get\s*\([^)]*\)\s*\.\s*normalize\s*\(/,
  /\bPattern\s*\.\s*matches\s*\(/,
];

export const JAVA: LanguageSpec = {
  id: 'java',
  paramsStyle: 'type-first',
  label: 'Java',
  extensions: ['.java'],
  body: 'braces',
  functionPatterns: [
    /(?:public|private|protected|static|final|synchronized|abstract|native|\s)+\s*(?:<[^>]+>\s*)?[\w<>\[\].,?\s]+\s+(?<name>[A-Za-z_]\w*)\s*\((?<params>[^)]*)\)\s*(?:throws\s+[\w.,\s]+)?\{/,
  ],
  lineComment: /^\s*(?:\/\/|\*|\/\*)/,
  sourcePatterns: JAVA_SOURCES,
  sanitizers: JAVA_SANITIZERS,
  sinks: JAVA_SINKS,
};

const CS_SINKS: SinkRule[] = [
  { pattern: /\b(?:SqlCommand|OdbcCommand|MySqlCommand|NpgsqlCommand)\s*\(\s*([^,)]*)/i, kind: 'sqli', argGroup: 1 },
  { pattern: /\b(?:Execute(?:Reader|NonQuery|Scalar)|ExecuteSqlRaw|FromSqlRaw)\s*\(\s*([^)]*)/i, kind: 'sqli', argGroup: 1 },
  { pattern: /\bProcess\s*\.\s*Start\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\bDiagnostics\s*\.\s*Process\s*\.\s*Start\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\b(?:File|Directory|FileStream|StreamReader|StreamWriter)\s*\.\s*(?!Exists|OpenRead)[A-Z]\w*\s*\(\s*([^,)]*)/, kind: 'pathtrav', argGroup: 1 },
  { pattern: /\b(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|ObjectStateFormatter)\b/, kind: 'deserialization', argGroup: 0 },
  { pattern: /\bnew\s+WebClient\s*\(\s*\)\s*\.\s*DownloadString\s*\(\s*([^)]*)/, kind: 'ssrf', argGroup: 1 },
  { pattern: /\bHttpClient\b[^;]*\.\s*GetAsync\s*\(\s*([^)]*)/, kind: 'ssrf', argGroup: 1 },
  { pattern: /\bResponse\s*\.\s*Write\s*\(\s*([^)]*)/, kind: 'xss', argGroup: 1 },
  { pattern: /\b(?:Html\.|HtmlEncoder\.|@Html\.Raw)\s*Raw\s*\(\s*([^)]*)/, kind: 'xss', argGroup: 1 },
  { pattern: /\bResponse\s*\.\s*Redirect\s*\(\s*([^)]*)/, kind: 'openredirect', argGroup: 1 },
  { pattern: /\b(?:LDAP|DirectorySearcher)\b[^;]*Filter\s*=\s*([^;]+)/, kind: 'ldap', argGroup: 1 },
];

const CS_SOURCES = [
  /\bRequest\s*\.\s*(?:QueryString|Form|Params|Cookies|Headers|Body|Query)\b/,
  /\bHttpContext\s*\.\s*Current\s*\.\s*Request\b/,
  /\b(?:query|body|route)\s*\[/,
  /\bConsole\s*\.\s*ReadLine\s*\(/,
  /\bEnvironment\s*\.\s*GetEnvironmentVariable\b/,
];

const CS_SANITIZERS = [
  /\bint\s*\.\s*Parse\s*\(/,
  /\bConvert\s*\.\s*ToInt\w+\s*\(/,
  /\bGuid\s*\.\s*Parse\s*\(/,
  /\bHtmlEncoder\s*\.\s*Default\s*\.\s*Encode\s*\(/,
  /\bHttpUtility\s*\.\s*HtmlEncode\s*\(/,
  /\bPath\s*\.\s*GetFileName\s*\(/,
  /\bUri\s*\.\s*EscapeDataString\s*\(/,
];

export const CSHARP: LanguageSpec = {
  id: 'csharp',
  paramsStyle: 'type-first',
  label: 'C#',
  extensions: ['.cs'],
  body: 'braces',
  functionPatterns: [
    /(?:public|private|protected|internal|static|async|virtual|override|sealed|partial|\s)+[\w<>\[\].,?\s]+\s+(?<name>[A-Za-z_]\w*)\s*\((?<params>[^)]*)\)\s*(?:where\s+[^{]+)?\{/,
  ],
  lineComment: /^\s*(?:\/\/|\*|\/\*)/,
  sourcePatterns: CS_SOURCES,
  sanitizers: CS_SANITIZERS,
  sinks: CS_SINKS,
};

const GO_SINKS: SinkRule[] = [
  { pattern: /\b(?:db|tx|conn)\s*\.\s*(?:Query|QueryRow|Exec|QueryContext|ExecContext)\s*\(\s*([^)]*)/, kind: 'sqli', argGroup: 1 },
  { pattern: /\b(?:fmt\s*\.\s*Sprintf)\s*\(\s*["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)/i, kind: 'sqli', argGroup: 0 },
  { pattern: /\bexec\s*\.\s*Command\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\bos\s*\.\s*(?:Open|OpenFile|ReadFile|WriteFile|Remove)\s*\(\s*([^)]*)/, kind: 'pathtrav', argGroup: 1 },
  { pattern: /\bhttp\s*\.\s*(?:Get|Post|NewRequest)\s*\(\s*([^)]*)/, kind: 'ssrf', argGroup: 1 },
  { pattern: /\b(?:template\s*\.\s*HTML|fmt\s*\.\s*Fprintf\s*\(\s*w)/, kind: 'xss', argGroup: 0 },
  { pattern: /\bgob\s*\.\s*NewDecoder\b|\bencoding\/gob\b/, kind: 'deserialization', argGroup: 0 },
];

const GO_SOURCES = [
  /\br\s*\.\s*(?:URL|FormValue|PostFormValue|Header|Body|Form)\b/,
  /\bc\s*\.\s*(?:Query|Param|PostForm|FormValue|Body)\b/,
  /\bhttp\s*\.\s*Request\b/,
  /\bos\s*\.\s*Args\b/,
];

const GO_SANITIZERS = [
  /\bstrconv\s*\.\s*(?:Atoi|ParseInt|ParseFloat|ParseBool)\s*\(/,
  /\btemplate\s*\.\s*HTMLEscapeString\s*\(/,
  /\bhtml\s*\.\s*EscapeString\s*\(/,
  /\bfilepath\s*\.\s*Base\s*\(/,
  /\burl\s*\.\s*QueryEscape\s*\(/,
  /\bpath\s*\.\s*Clean\s*\(/,
];

export const GOLANG: LanguageSpec = {
  id: 'go',
  label: 'Go',
  extensions: ['.go'],
  body: 'braces',
  functionPatterns: [/func\s+(?:\([^)]*\)\s*)?(?<name>[A-Za-z_]\w*)\s*\((?<params>[^)]*)\)/],
  lineComment: /^\s*\/\//,
  sourcePatterns: GO_SOURCES,
  sanitizers: GO_SANITIZERS,
  sinks: GO_SINKS,
};

const RUST_SINKS: SinkRule[] = [
  { pattern: /\bsqlx::query\s*\(\s*(&format!|format!)/, kind: 'sqli', argGroup: 0 },
  { pattern: /\bformat!\s*\(\s*["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)/i, kind: 'sqli', argGroup: 0 },
  { pattern: /\bCommand\s*::\s*new\s*\([^)]*\)\s*\.\s*(?:arg|args)\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\bstd::process::Command\b[^;]*/, kind: 'rce', argGroup: 0 },
  { pattern: /\b(?:fs::read_to_string|fs::read|File::open|fs::write|fs::remove_file)\s*\(\s*([^)]*)/, kind: 'pathtrav', argGroup: 1 },
  { pattern: /\breqwest\s*::\s*get\s*\(\s*([^)]*)/, kind: 'ssrf', argGroup: 1 },
  { pattern: /\bunsafe\s*\{[^}]*from_raw_parts/, kind: 'rce', argGroup: 0, note: 'unsafe memory construction' },
];

const RUST_SOURCES = [
  /\b(?:query|params)\s*\.\s*(?:get|get_as)\b/,
  /\bweb::Form\b|\bweb::Query\b|\bweb::Json\b/,
  /\bJson\s*\(\s*\w+\s*\)/,
  /\bstd::env::args\b/,
];

const RUST_SANITIZERS = [
  /\bparse::<\w+>\s*\(\s*\)/,
  /\b\.\s*parse\s*\(\s*\)\s*\?/,
  /\bhtml_escape\s*::\s*encode\s*\(/,
  /\bPath\s*::\s*new\s*\(/,
  /\bsanitize_filename\b/,
];

export const RUST: LanguageSpec = {
  id: 'rust',
  label: 'Rust',
  extensions: ['.rs'],
  body: 'braces',
  functionPatterns: [/(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(?<name>[A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\((?<params>[^)]*)\)/],
  lineComment: /^\s*\/\//,
  sourcePatterns: RUST_SOURCES,
  sanitizers: RUST_SANITIZERS,
  sinks: RUST_SINKS,
};

const C_SINKS: SinkRule[] = [
  { pattern: /\b(?:strcpy|strcat|sprintf|vsprintf|gets|scanf|sscanf)\s*\(\s*([^,)]*)/, kind: 'rce', argGroup: 1, note: 'unbounded memory write' },
  { pattern: /\b(?:memcpy|memmove)\s*\(\s*([^,]*),\s*([^,]*),\s*([^)]*)/, kind: 'rce', argGroup: 3, note: 'length from tainted value' },
  { pattern: /\b(?:system|popen|execl|execlp|execv|execvp)\s*\(\s*([^)]*)/, kind: 'rce', argGroup: 1 },
  { pattern: /\b(?:fopen|open)\s*\(\s*([^,)]*)/, kind: 'pathtrav', argGroup: 1 },
  { pattern: /\b(?:printf|fprintf)\s*\(\s*(?:[^,]+,\s*)?([A-Za-z_]\w*)\s*\)/, kind: 'rce', argGroup: 1, note: 'format string from variable' },
  { pattern: /\b(?:SQLExec|mysql_query|PQexec)\s*\(\s*([^)]*)/, kind: 'sqli', argGroup: 1 },
];

const C_SOURCES = [
  /\bargv\[\d+\]/,
  /\bgetenv\s*\(/,
  /\b(?:fgets|gets|read|recv|scanf)\s*\(/,
  /\b(?:request|input|buf|user_input)\b/,
];

const C_SANITIZERS = [
  /\bstrncpy\s*\(/,
  /\bsnprintf\s*\(/,
  /\bstrncat\s*\(/,
  /\batoi\s*\(/,
  /\bstrtol\s*\(/,
  /\brealpath\s*\(/,
];

export const C_LANG: LanguageSpec = {
  id: 'c',
  paramsStyle: 'type-first',
  label: 'C / C++',
  extensions: ['.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh'],
  body: 'braces',
  functionPatterns: [
    /^(?!\s*(?:if|for|while|switch|return|else)\b)[\w\s*&:<>,]+?\b(?<name>[A-Za-z_]\w*)\s*\((?<params>[^;{)]*)\)\s*\{/m,
  ],
  lineComment: /^\s*(?:\/\/|\*|\/\*)/,
  sourcePatterns: C_SOURCES,
  sanitizers: C_SANITIZERS,
  sinks: C_SINKS,
};

export const LANGUAGES: LanguageSpec[] = [JS_TS, PYTHON, PHP, JAVA, CSHARP, GOLANG, RUST, C_LANG];

export function languageFor(file: string): LanguageSpec | null {
  const lower = file.toLowerCase();
  for (const lang of LANGUAGES) {
    if (lang.extensions.some((ext) => lower.endsWith(ext))) return lang;
  }
  return null;
}

export const SINK_TITLES: Record<SinkRule['kind'], { title: string; cwe: string; owasp: string; severity: 'critical' | 'high' | 'medium' | 'low'; cvss: number; remediation: string }> = {
  sqli: {
    title: 'SQL Injection',
    cwe: 'CWE-89',
    owasp: 'A03:2021 Injection',
    severity: 'critical',
    cvss: 9.1,
    remediation: 'Parameterise every query (prepared statements / ORM bindings). Never concatenate or interpolate untrusted values into SQL strings.',
  },
  rce: {
    title: 'OS Command / Code Injection',
    cwe: 'CWE-78',
    owasp: 'A03:2021 Injection',
    severity: 'critical',
    cvss: 9.8,
    remediation: 'Avoid shell invocation; pass argument arrays to language-native exec APIs. If a shell is unavoidable, allowlist-validate every argument and never interpolate input.',
  },
  pathtrav: {
    title: 'Path Traversal / Unsafe File Access',
    cwe: 'CWE-22',
    owasp: 'A01:2021 Broken Access Control',
    severity: 'high',
    cvss: 7.5,
    remediation: 'Canonicalise the resolved path and verify it stays within an allowlisted base directory. Prefer opaque IDs over filenames supplied by users.',
  },
  xss: {
    title: 'Cross-Site Scripting (unencoded output)',
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    severity: 'high',
    cvss: 8.2,
    remediation: 'Apply context-aware output encoding at the sink, enable auto-escaping templates, and enforce a strict CSP.',
  },
  deserialization: {
    title: 'Unsafe Deserialization',
    cwe: 'CWE-502',
    owasp: 'A08:2021 Software and Data Integrity Failures',
    severity: 'critical',
    cvss: 9.8,
    remediation: 'Never deserialize untrusted data with unsafe loaders. Use JSON with schema validation or signed/allowlisted serializers.',
  },
  ssrf: {
    title: 'Server-Side Request Forgery',
    cwe: 'CWE-918',
    owasp: 'A10:2021 SSRF',
    severity: 'high',
    cvss: 8.6,
    remediation: 'Validate destinations against an explicit allowlist, block private/link-local/metadata ranges, and pin DNS resolution.',
  },
  ldap: {
    title: 'LDAP Injection',
    cwe: 'CWE-90',
    owasp: 'A03:2021 Injection',
    severity: 'high',
    cvss: 7.4,
    remediation: 'Escape special LDAP characters per RFC 4515 and use parameterised directory APIs.',
  },
  xpath: {
    title: 'XPath Injection',
    cwe: 'CWE-643',
    owasp: 'A03:2021 Injection',
    severity: 'high',
    cvss: 7.4,
    remediation: 'Use parameterised XPath (XPathVariableResolver) and never concatenate input into expressions.',
  },
  openredirect: {
    title: 'Open Redirect',
    cwe: 'CWE-601',
    owasp: 'A01:2021 Broken Access Control',
    severity: 'medium',
    cvss: 6.1,
    remediation: 'Redirect only to relative paths or an explicit destination allowlist.',
  },
  ssti: {
    title: 'Server-Side Template Injection',
    cwe: 'CWE-1336',
    owasp: 'A03:2021 Injection',
    severity: 'critical',
    cvss: 9.1,
    remediation: 'Never compile user input as a template. Render user data through auto-escaping sandboxed template contexts.',
  },
};
