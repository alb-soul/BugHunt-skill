# Taint Sinks — referensi per bahasa

Dipakai oleh `source-audit`. Fokus: **source**, **sanitizer yang benar-benar
efektif**, dan **sink** yang sering berujung bayaran. Bukan daftar lengkap —
tambahkan temuan lokal ke tabel ini saat hunt.

## Cara pakai

1. Cari sink dulu (paling murah), lalu telusuri balik ke source.
2. Atau cari source dulu (route/parameter), lalu telusuri maju ke sink.
3. Sanitizer hanya dianggap efektif kalau berada **di jalur data yang sama**
   dan **tepat sebelum sink** (bukan di layer lain/klien).

## 1. JavaScript / TypeScript

### Source
`req.query.*`, `req.body.*`, `req.params.*`, `req.headers.*`, `req.cookies.*`,
`searchParams.get()`, `location.hash/search`, `postMessage` event.data,
`window.name`, `document.referrer`, body webhook, file upload metadata.

### Sink
| Sink | Kelas | Catatan |
|---|---|---|
| `db.query(str)`, `db.raw`, `knex.raw`, `sequelize.query` | SQLi | parameterized (`?`/`$1`) aman |
| `$where`, `mapReduce`, operator dari body | NoSQLi | `{"$ne":null}` |
| `child_process.exec/execSync`, `spawn(..., {shell:true})` | CMDi | `execFile`/`spawn` array lebih aman |
| `eval`, `new Function`, `vm.runIn*`, `setTimeout(string)` | RCE | |
| `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML` | XSS | |
| `dangerouslySetInnerHTML`, `React.createElement` dengan string | XSS | |
| `res.send(userInput)` dengan `Content-Type: text/html` | XSS | |
| `axios/fetch/got/request(userUrl)` | SSRF | cek allowlist + redirect |
| `fs.readFile/writeFile`, `path.join(base, user)` | Path traversal | `path.resolve` + prefix check |
| `jwt.verify(token)` tanpa `algorithms` | Auth bypass | `none`/confusion |
| `deserialize`, `node-serialize`, `funcster` | RCE | |
| `lodash.merge/set`, `Object.assign` pada objek dari body | Prototype pollution | `__proto__` |
| `mysql.format` dengan identifier user | SQLi | escaping identifier beda |

### Sanitizer efektif
`db.query(sql, [params])` · `?`/`$1` placeholder · `parseInt(x,10)` untuk angka ·
`encodeURIComponent` (konteks URL, bukan HTML) · `DOMPurify.sanitize` ·
`escape-html` · `validator.isURL` **dengan allowlist** · `path.resolve` + cek
prefix · `algorithms: ["RS256"]` pada `jwt.verify` · `Object.create(null)` untuk
map · `JSON.parse` (bukan sanitizer taint, hanya parsing).

### Grep
```bash
rg -n --glob '!node_modules' -e 'innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML' .
rg -n --glob '!node_modules' -e 'child_process|execSync|exec\(|spawn\(|new Function|eval\(' .
rg -n --glob '!node_modules' -e '\.query\(|\.raw\(|knex\.raw|sequelize\.query|\$where' .
rg -n --glob '!node_modules' -e 'axios\.|fetch\(|got\(|request\(|http\.get|https\.get' .
```

## 2. Python

### Source
`request.args/form/json/values/files/headers/cookies`, `sys.argv`,
`input()`, `pickle` payload, `yaml.load`, webhook body, `subprocess` args,
template context dari user.

### Sink
| Sink | Kelas |
|---|---|
| `cursor.execute(f"...")`, `%`/`.format` ke SQL | SQLi |
| `Model.objects.raw`, `.extra(where=...)`, `connection.cursor()` | SQLi |
| `os.system`, `os.popen`, `subprocess.*(shell=True)` | CMDi |
| `eval`, `exec`, `compile` | RCE |
| `pickle.loads`, `marshal.loads`, `yaml.load` (non-safe) | Deserialization |
| `render_template_string`, `jinja2.Template(user)` | SSTI |
| `mark_safe`, `|safe`, `autoescape off`, `Markup` | XSS |
| `requests.get(user_url)`, `urllib.request.urlopen` | SSRF |
| `open(user_path)`, `send_file`, `os.path.join` | Path traversal |
| `redirect(user_url)` | Open redirect |
| `getattr(obj, user)`, `importlib.import_module(user)` | Object injection |

### Sanitizer efektif
`bleach.clean` · `markupsafe.escape` · `html.escape` · `yaml.safe_load` ·
`defusedxml` · `shlex.quote` (bukan pengganti allowlist) · `int()`/`float()` ·
`os.path.realpath` + prefix check · ORM parameterized · `secrets.compare_digest`
· `hmac` untuk signature · Pydantic schema (hanya kalau field dideklarasikan
eksplisit; `dict` bebas = mass assignment).

### Grep
```bash
rg -n -e 'render_template_string|Markup\(|mark_safe|\|safe|autoescape' .
rg -n -e 'pickle\.loads|yaml\.load\(|marshal\.loads|eval\(|exec\(' .
rg -n -e 'subprocess\.(run|call|Popen)|os\.system|os\.popen|shell=True' .
rg -n -e '\.raw\(|\.extra\(|cursor\.execute|\.format\(.*SELECT|f".*SELECT' .
```

## 3. Java / Kotlin

### Source
`@RequestParam`, `@PathVariable`, `@RequestBody`, `HttpServletRequest.getParameter`,
header/cookie, `MultipartFile`, message queue payload.

### Sink
| Sink | Kelas |
|---|---|
| `Statement.execute*` dengan concat, `createQuery(str)`, `@Query` native | SQLi |
| `Runtime.getRuntime().exec`, `ProcessBuilder` dengan string | CMDi |
| `ObjectInputStream.readObject`, `XMLDecoder`, `SnakeYAML` non-safe | Deserialization |
| `SpelExpressionParser.parseExpression(user)` | SpEL injection |
| `ScriptEngine.eval` | RCE |
| `new URL(user).openConnection()` | SSRF |
| `new File(user)`, `Paths.get(user)` | Path traversal |
| `response.getWriter().write(user)` | XSS |
| `Class.forName(user)`, `Method.invoke` | Reflection |
| `@RequestMapping` tanpa auth di method | AuthZ |

### Sanitizer efektif
`PreparedStatement` + `set*` · JPA `@Param` binding · `@Valid` + constraint
(BV) · `HtmlUtils.htmlEscape` · allowlist enum · `Path.normalize` + startsWith ·
`SimpleEvaluationContext` (bukan `StandardEvaluationContext`) · `URL` allowlist +
`InetAddress` check.

### Grep
```bash
rg -n -e 'Statement|executeQuery|createQuery|createNativeQuery' .
rg -n -e 'Runtime\.getRuntime|ProcessBuilder|ScriptEngine|SpelExpressionParser' .
rg -n -e 'ObjectInputStream|readObject|XMLDecoder|SnakeYAML|yaml\.load' .
rg -n -e 'new URL\(|openConnection|HttpClient|RestTemplate|WebClient' .
```

## 4. PHP

### Source
`$_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES/$_SERVER`, `php://input`,
`json_decode(file_get_contents("php://input"))`.

### Sink
| Sink | Kelas |
|---|---|
| `mysqli_query`/`PDO::query` dengan concat | SQLi |
| `system`, `exec`, `shell_exec`, `passthru`, `popen`, backtick | CMDi |
| `eval`, `assert(string)`, `create_function`, `preg_replace /e` | RCE |
| `unserialize`, `phar://` | Deserialization |
| `include/require` dengan path user | LFI/RFI |
| `file_get_contents`, `readfile`, `fopen` | Path traversal/SSRF |
| `echo`/`print` user tanpa escape | XSS |
| `header("Location: $user")` | Open redirect |
| `extract($_POST)`, `$$var` | Variable overwrite |
| `move_uploaded_file` tanpa validasi | Upload RCE |

### Sanitizer efektif
PDO prepared (`bindParam`) · `mysqli_real_escape_string` (hanya string, bukan
identifier) · `htmlspecialchars($x, ENT_QUOTES)` · `filter_var` dengan
`FILTER_VALIDATE_*` · `basename()` + allowlist · `realpath` + prefix ·
`password_hash`/`hash_equals` · `json_encode` untuk output JS.

### Grep
```bash
rg -n -e '\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)' .
rg -n -e 'system\(|exec\(|shell_exec|passthru|popen|`' .
rg -n -e 'unserialize\(|eval\(|include|require' .
rg -n -e 'mysqli_query|->query\(|PDO::query|->exec\(' .
```

## 5. Go

### Source
`r.URL.Query()`, `r.FormValue`, `r.PostForm`, `json.NewDecoder(r.Body)`,
header, `c.Param` (gin), `c.Query`, `mux.Vars`.

### Sink
| Sink | Kelas |
|---|---|
| `db.Query(fmt.Sprintf(...))`, `db.Exec` concat | SQLi |
| `exec.Command("sh","-c", user)` | CMDi |
| `os.Open`/`ioutil.ReadFile` dengan path user | Path traversal |
| `http.Get(user)`, `client.Do(req)` | SSRF |
| `text/template` (bukan `html/template`) | XSS |
| `gob.NewDecoder(...).Decode` | Deserialization |
| `plugin.Open(user)` | RCE |

### Sanitizer efektif
`db.Query(query, args...)` placeholder · `exec.Command(name, args...)` tanpa
shell · `filepath.Clean` + prefix check · `html/template` · `url.Parse` +
allowlist · `strconv.Atoi`.

## 6. Ruby / Rails

| Sink | Kelas |
|---|---|
| `where("... #{x}")`, `find_by_sql`, `execute` | SQLi |
| `system`, `exec`, `%x`, backtick, `Open3` dengan string | CMDi |
| `eval`, `instance_eval`, `send(user)` | RCE |
| `Marshal.load`, `YAML.load` (non-safe) | Deserialization |
| `render inline:`, `ERB.new(user)` | SSTI |
| `raw`, `html_safe`, `sanitize` salah konfigurasi | XSS |
| `open(user)` / `IO.read` | Path traversal/SSRF |
| `redirect_to params[:next]` | Open redirect |
| `constantize`, `classify` | Constant injection |

Sanitizer: ActiveRecord placeholder (`where(id: x)`), strong params
(`permit` eksplisit), `ERB::Util.html_escape`, `sanitize` allowlist,
`YAML.safe_load`, `File.expand_path` + prefix.

## 7. C# / .NET

| Sink | Kelas |
|---|---|
| `SqlCommand` + concat, `FromSqlRaw`/`ExecuteSqlRaw` dengan interpolasi | SQLi |
| `Process.Start` dengan string | CMDi |
| `BinaryFormatter`, `LosFormatter`, `ObjectStateFormatter` | Deserialization |
| `ViewState` tanpa MAC / machineKey bocor | RCE |
| `Html.Raw(user)`, `Response.Write(user)` | XSS |
| `File.ReadAllText(user)`, `Path.Combine` | Path traversal |
| `HttpClient.GetAsync(user)` | SSRF |
| `Type.GetType(user)`, `Activator.CreateInstance` | Object injection |
| `[AllowAnonymous]`/`[Authorize]` salah pasang | AuthZ |

Sanitizer: parameterized `SqlParameter`, `HtmlEncode`, `Path.GetFullPath` +
prefix, `JavaScriptEncoder`, model binding dengan `[Bind]` eksplisit.

## 8. Rust

| Sink | Kelas |
|---|---|
| `format!` ke `sqlx::query`/`diesel::sql_query` | SQLi |
| `Command::new("sh").arg("-c").arg(user)` | CMDi |
| `std::fs::read`/`File::open` | Path traversal |
| `reqwest::get(user)` | SSRF |
| `serde_json` + `unsafe`/`from_str` ke struct dengan `#[serde(flatten)]` | Mass assignment |
| `unsafe { }` transmute/pointer | Memory safety |

Sanitizer: `sqlx::query!`/bind, `Command` arg array, `canonicalize` + prefix,
allowlist, `#![forbid(unsafe_code)]`.

## 9. Solidity (cepat)

| Sink | Kelas |
|---|---|
| `delegatecall` ke target user | Proxy hijack |
| `call{value:}` tanpa cek hasil | Reentrancy/DoS |
| `tx.origin` untuk auth | Auth bypass |
| `block.timestamp` untuk randomness | Predictable |
| `selfdestruct` | Rug |
| unchecked arithmetic | Overflow |
| `onlyOwner` tidak ada di fungsi sensitif | Access control |

Detail: `web3-audit`, `meme-coin-audit`.

## 10. Framework-specific entrypoint

| Framework | Entrypoint | Middleware auth |
|---|---|---|
| Express | `app.use`, `app.METHOD`, `router.METHOD` | cek urutan `app.use(auth)` sebelum route |
| Next.js | `pages/api/*`, `app/**/route.ts`, `"use server"` | `middleware.ts` matcher; server action = endpoint |
| NestJS | `@Controller` + `@Get/@Post`, `@UseGuards` | guard global vs per-route |
| Fastify | `fastify.route`, `preHandler` | hook encapsulation |
| Django | `urls.py` -> `views.py`, DRF `@api_view`, ViewSet | `permission_classes`, middleware |
| Flask/FastAPI | `@app.route`, `@router.get`, `Depends` | decorator `login_required`, dependency |
| Spring | `@RequestMapping`, `@RestController`, `SecurityFilterChain` | `permitAll`/`authenticated` per path |
| Laravel | `routes/web.php`, `routes/api.php`, `Route::middleware` | `auth`/`can` middleware group |
| Rails | `config/routes.rb`, `before_action` | `skip_before_action` = red flag |
| ASP.NET | `[Route]`, `[ApiController]`, `[Authorize]` | `[AllowAnonymous]` override |
| GraphQL | resolver / `type Query` | field-level auth sering hilang |

## 11. Sanitizer yang sering disalahartikan

| Terlihat aman | Kenapa belum tentu |
|---|---|
| `htmlspecialchars` | tidak aman untuk konteks atribut/JS/URL tanpa `ENT_QUOTES` + encoding sesuai konteks |
| `strip_tags` | bukan sanitizer XSS; atribut/event handler lolos |
| `addslashes` | bukan pengganti prepared statement |
| `preg_replace('/[^a-z0-9]/','')` | aman hanya jika benar-benar dipakai untuk seluruh nilai |
| `parseInt` | aman untuk angka, tapi `parseInt("1;DROP")` = `1` (aman) vs `Number()` = `NaN` |
| `filter_var(FILTER_SANITIZE_STRING)` | deprecated, tidak menghilangkan semua vektor |
| `yaml.safe_load` | aman untuk deserialization, bukan untuk logika bisnis |
| `DOMPurify` | cek konfigurasi (`ALLOW_UNKNOWN_PROTOCOLS`, `ADD_ATTR`) |
| WAF/validator di klien | bisa dilewati dengan request langsung |
| `urllib.parse.quote` | bukan allowlist host untuk SSRF |
