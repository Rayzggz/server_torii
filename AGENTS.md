# Server Torii:Agent 开发指南

给参与本仓库开发的 AI agent(和新贡献者)看。先读完第 1–4 节再动代码;第 5 节之后按任务查阅。
面向使用者的说明在 [README](README-zh_cn.md)、[迁移指南](MIGRATION-zh_cn.md) 和文档站
(<https://rayzggz.github.io/server_torii-docs/zh/>,独立仓库 `server_torii-docs`)。

## 1. 这是什么

Server Torii 是挂在 Nginx 后面的 DDoS/CC 清洗程序(Go,单二进制,无数据库)。

- Nginx 里的连接器模块 [ngx_torii](https://github.com/Rayzggz/ngx_torii)(独立的 C 仓库)把每个受保护的请求
  先发到 Torii 的 `/v1/check`,按响应头 `Torii-Decision` 决定放行,还是把 Torii 的响应(403/429/验证页/跳转)原样交给访客。
- 请求结束后,连接器再用一个 UDP/Unix 数据报(JSON)把结果报给 Torii,供流量分析器使用。
- 多个节点可以用 gossip 互相同步临时封禁/挑战规则。

Torii **看不到请求体**,也不代理流量:它只根据连接器转述的请求头做判断。当前版本 `2.0.0-beta`
(`internal/version`),与 1.x 完全不兼容。

## 2. 常用命令

```bash
make build                                   # = go build -ldflags "-X …buildCommit=…" -o server_torii ./cmd/server_torii
go mod tidy -diff                            # CI 第一步:go.mod/go.sum 必须整洁
go vet ./...
go test -race -count=1 ./...                 # CI 用的命令;-race 需要 cgo
golangci-lint run                            # v2,默认 standard 集合(errcheck govet ineffassign staticcheck unused)
./server_torii -check-config -config <目录>  # 按启动时的方式加载全部配置,一次报出所有问题
bash tests/e2e/test.sh [组名]                # 端到端:10 个真实进程,只能在 Linux/WSL 跑,全量约几分钟
NGX_TORII_SRC=../ngx_torii bash tests/e2e/nginx.sh [组名]   # 同一批场景,前面放一个真 nginx
bash scripts/update-aibot-ranges_test.sh     # 地址表更新脚本的测试(不联网)
make aibot-ranges                            # 联网刷新 internal/aibot/ranges/*.txt,变了的要提交
```

CI(`.github/workflows/ci.yml`)只跑 tidy 检查、`go vet`、`go test -race` 和 golangci-lint;**e2e 不在 CI 里**,
改了行为要自己跑。

平台注意:

- Windows 原生可以 `go build`、`go vet`、`go test ./...`(没有 cgo 就去掉 `-race`)、`golangci-lint`。
  `-race`、e2e、SIGHUP 重载、Unix socket 相关的验证请在 Linux 或 WSL 里做
  (`wsl -e bash -lc 'cd /mnt/c/…/server_torii && go test -race ./...'`)。
- `scripts/` 和 `tests/e2e/` 下的 `.sh/.yml/.conf/.tsv/.txt` 由 `.gitattributes` 固定为 LF,不要写成 CRLF。
- 改了 e2e 脚本后跑 `shellcheck -x`(命令见 `tests/e2e/README.md` 的 Validation 一节)。

本地手动运行:`config_example/` 不能直接用——`torii.yml` 里的路径是 `/www/server_torii/...`(`rule_path`
必须是存在的目录),示例的 `global_secret` 和 `Server.yml` 里的 `altcha_hmac_secret` 是公开值,会被拒绝。
拷一份出来改路径、换密钥、删掉 `altcha_hmac_secret`,再 `go run ./cmd/server_torii -config <目录>`。
GeoIP 库固定读 `<torii.yml 所在目录>/data/GeoLite2-Country.mmdb`。最省事的可运行样例是
`tests/e2e/fixtures/`(`lib.sh` 的 `setup_cluster` 展示了怎么把它变成一个节点的配置)。

## 3. 目录结构

```
cmd/server_torii/main.go   入口:加载配置、组装 state.Runtime、信号循环(SIGHUP 重载,SIGINT/SIGTERM 退出)
internal/
  server/      HTTP 服务。server.go 路由;v1.go 连接器协议;checker.go 检查管线;torii.go 验证页/健康检查/外部挑战回调
  feature/     检查的唯一清单:顺序、名字、开关位、能否被 skip
  check/       每个检查的实现(Lists、CustomRules、…、Challenge),以及 CAPTCHA、cookie、爬虫 DNS 验证
  action/      Verdict/Decision(管线状态)、Action 词汇表、ActionRuleEngine(临时规则)、URI 归一化
  request/     UserRequest:每个请求解析一次的数据(地址、国家、客户端 key、URI 的各个形式)
  uriform/     把请求目标换算成 nginx 实际使用的路径(解码一次、处理 . 和 ..、合并斜杠),给出规则要比对的各个形式
  state/       Runtime:进程级共享状态与接口(限速计数器、规则引擎、日志、分析器、gossip)
  config/      torii.yml 与每站点 Server.yml 的模型、严格解码、校验、映射、快照与热重载
  rules/       自定义规则表达式:lexer → parser(带类型检查)→ 可并发求值的 Program
  scanner/     内置漏洞扫描器特征库(scanner.go 规则,signatures.go 词表)
  integrity/   浏览器完整性规则(请求头、Client Hints、头顺序、TLS ClientHello)
  aibot/       AI 爬虫清单与其运营方公布的地址段(ranges/*.txt 用 go:embed 编进二进制)
  analyzer/    自适应流量分析:接收请求报告(report.go)、分窗统计(stats.go)、热点 URI 与可疑 IP(detect.go)
  gossip/      节点间同步临时规则:签名、去重、随机扩散、定期全量同步
  ratelimit/   精确滑动窗口计数器(分桶、有容量上限)与限速写法 "150/10s" 的解析
  token/       cookie 令牌的签名与校验(v3.<ts>.<HMAC>)
  logx/        基于 log/slog 的日志:节点日志 + 每站点 events.log,nginx 风格的 key=value 文本行
  geoip/ iptrie/ urllist/ sockfile/ version/   各如其名的小工具包
config_example/   随发布提供的示例配置、错误页模板、GeoLite2 库(测试也读它)
scripts/          update-aibot-ranges.sh 及其测试
tests/e2e/        Bash 端到端测试:lib.sh(工具)、scenarios/<组>.sh、fixtures/、nginx_lib.sh
```

包依赖方向(不要反过来引用):`server → check → state → {config, action, ratelimit, logx, request}`;
`uriform` 是叶子包,`request/urllist/rules/config` 都用它;
`config` 依赖 `action/feature/rules/scanner/integrity/aibot/ratelimit`,不依赖 `state`;`state` 通过接口
(`state/interfaces.go`)使用 analyzer、gossip 和爬虫验证器,**不 import 它们**。

## 4. 一个请求怎么走

1. `server.ServeHTTP` 按路径分发:`/v1/check`(检查)、`/v1/public/…`(浏览器直接访问的端点:CAPTCHA 提交、
   ALTCHA 出题、外部挑战回调、健康检查)、`<web_path>/gossip`、`<web_path>/health_check`。
2. `v1Request`(`server/v1.go`)读连接器的固定请求头 `Torii-Site / Torii-Client-IP / Torii-URI / Torii-Host /
   Torii-Method / Torii-Features`,**一次性**算好:解析地址(不是 IP 直接 500)、取配置快照、定位站点
   (未知站点返回 500)、客户端 key、国家、URI 的各个形式、功能开关位。回答里没有 `Torii-Decision` 表示"没做出决策",
   由连接器的 `torii_on_error` 处理。例外是不带决策头的 400 和 431:这是 net/http 读不懂访客的请求
   (例如请求头里有控制字符)时自己回的,访客可以随意触发,所以连接器不管 `torii_on_error` 怎么设都拒绝。
   因此检查端点的代码不能用 400/431 表示别的问题,连接器或配置的错误一律用 5xx。
3. `runChecks`(`server/checker.go`)按 `feature.Pipeline()` 的顺序跑检查:

   `Lists → CustomRules → CountryRule → VerifyBot → BrowserIntegrity → ActionRule → Scanner → HTTPFlood → Challenge`

   每个检查的签名都是 `func(request.UserRequest, *config.RuleSet, *action.Decision, *state.Runtime)`,
   通过**修改 `*action.Decision`** 表达结果(NGX_OK 风格,不是返回值):
   - `decision.SetVerdict(action.Done, …)` 结束管线;什么都不做就是继续。
   - 要求挑战时只置 `decision.RequireChallenge`(用 `applyAction`),后面的检查照常运行,可以给出更严厉的结果;
     最后由 `Challenge` 检查统一执行。这个标记无视 Challenge 的开关和 skip。
   - `decision.Detail` 写"检查内部是谁决定的"(列表名、规则 ID),管线把它拼成 `Torii-Reason`
     (如 `Lists:url_block`、`Scanner:secrets.env`);`decision.Note` 是只进日志的补充说明。
   - `decision.SkipMask` 由自定义规则的 `skip` 动作设置。
4. 放行回 204 加 `Torii-Decision: pass`;否则 `serveVerdict` 回对应页面:block→403、rate_limit→429、
   challenge→503 验证页(或 302 到外部服务商),并设置 `__torii_session_id`。响应头总长不能超过 Nginx 默认的
   `proxy_buffer_size`(4096 字节),否则 Nginx 自己回 502,决策就丢了:由访客输入决定长度的内容放进响应头前要先限长
   (见 `redirectToExternalMigration`)。
5. **决策日志只有一处**:`runChecks` 末尾的 `logDecision`。检查本身不写"拦了谁",只在 observe/计数这类
   不产生决策的情况下用 `rt.Event` 记一行。

状态与并发:

- 站点配置是不可变快照(`config.Manager`,`atomic.Pointer`);请求开始时取一次,全程用它。
  重载失败保留旧快照。`Reload` 的 `beforeSwap` 钩子在新快照可见**之前**调整限速计数器的窗口。
- `state.Runtime` 的字段都可为 nil,缺了就关闭相应行为;很多方法对 nil 接收者安全。新代码保持这个约定,
  测试因此可以只构造用得到的部分。
- 凡是"数客户端"的地方(限速、临时规则、分析器、cookie 绑定)一律用 `reqData.ClientKey()`:
  IPv4 是地址本身,IPv6 是 `ipv6_prefix`(默认 /64)网段的首地址。需要真实地址(列表、GeoIP、DNS 验证)时用
  `ClientAddr()`。日志和页面显示用 `RemoteIP`。
- `reqData.Uri` 是客户端发来的原文,用于日志、签名、计数键,以及自带解码的 scanner。拿**站点的规则比对路径**时用 `reqData.URIForms()`:
  原文、按 `merge_slashes on` 归一化、按 `merge_slashes off` 归一化,去重后通常只有一个。
  对请求不利或只记录的(block、challenge、log)任一形式匹配就生效(`Forms.Any`);放行类的(列表的 allow,规则的
  allow、skip、continue)要所有形式都匹配(`Forms.All`),nginx 会拒绝的目标一律不放行。允许列表的正则只看路径,不看查询串。
  只是转义不同(中文、空格、`%61`)不算另一个形式:`Form.Plain` 是解码后的写法,站点写的是原字符还是 `%XX` 都要能匹配,
  所以比对一律经过 `Form.Ask`,不要直接拿某个字符串比。它给出两个回答:`surely` 只看路径本身,用于放行;`possibly`
  还算上客户端自己选的写法(如 `%2e`),用于拦截;`not` 把两者互换。`/ \ ; % ? #` 和控制字符的转义会改变含义,仍是单独的形式。
  归一化必须与 nginx 的 `ngx_http_parse_complex_uri` 逐字节一致,改它要拿真 nginx 的 `$uri` 对照。
  `action.CleanPath` 和 scanner 的解码是另外的用途(分组、找特征),不能拿来判断路径。
- 限速计数器、临时规则、日志、分析器状态全部**按站点 ID 隔离**。
- SIGHUP 依次做:重开日志文件 → 重读 `log_level`(torii.yml 里只有这一项会热更新)→ 重载 GeoIP → 重载所有站点规则。
  torii.yml 的其他项要重启。

## 5. 不要推翻的设计决定

这些是维护者多轮讨论后定下的,改动前先问,不要"顺手优化":

- 检查链保持"修改 `*Decision`"的形式,不改成返回值。
- 请求进入时一次解析打包(地址、国家、key);浏览器证据和 UA 解析是惰性的,不挪到入口。
- 挑战是独立模块:CAPTCHA(hcaptcha/altcha)与外部挑战互斥,合成一个 `challenge` 段。
- 大 IP 名单走 trie 快速路径("命名列表 + 绑定动作",规则里用 `$name` 引用),不并进表达式引擎。
- 限速计数器保持**精确**滑动窗口,不换近似算法。
- 站点 `Server.yml` 的**每一段都必填**(关闭用 `enabled: false`),所以不需要"某功能依赖另一段"的运行时兜底。
  未知键、非法值一律拒绝整个文件,不修不跳。
- cookie 密钥只有一把,由 `global_secret` 派生(`MainConfig.CookieKey()`);不做多密钥/密钥标识。
  同一 `global_secret` 的所有节点必须能互认 cookie——令牌里不能有任何节点相关的东西。
- 与外部挑战服务商之间的协议不动:`CalculateRedirectHMAC`、`CalculateExternalMigrationHMAC` 的格式,
  以及外部模式会话 ID 的 `<unix 秒>:<hex HMAC>` 形式(服务商要读冒号前的时间戳)。
- `enable_gossip` 和 `peers` 留在 torii.yml 顶层,不合并成 gossip 段。
- 日志是可读文本行,不是 JSON;`log_level` 只有全局一个,不做站点级覆盖。
- 不使用 JA4(有商用限制):TLS 指纹用连接器自定义的 `Torii-TLS` 格式。
- scanner 特征库的准入标准是"带浏览器的访客和站点自己的应用都没有理由发出这样的请求"。只是"少见"的不收;
  SQL 注入/XSS 关键字不收;站点可能真的在用的东西放进可选分组(`wordpress`、`panels`、`stack`)。

## 6. 对外契约:改这些等于改协议

| 契约 | 位置 | 改动时 |
| --- | --- | --- |
| 连接器协议 v1:路径、`Torii-*` 请求头、`Torii-Decision`/`Torii-Reason`、verdict 的字面值 `pass/block/challenge/rate_limit` | `server/v1.go`、`action/action.go` | 必须同步改 ngx_torii(它只比较 `Torii-Decision` 是否为 `pass`,其余原样透传) |
| 不带 `Torii-Decision` 的状态码:400/431 = 访客的请求读不懂(连接器一律拒绝),其余 = 没做出决策(按 `torii_on_error`) | `server/v1.go` 顶部注释;400/431 由 net/http 产生 | 必须同步改 ngx_torii;升级 Go 大版本时确认 net/http 仍回这两个状态(`TestV1UnreadableRequestIsRefusedByStatus`) |
| 连接器附带的连接信息头 `Torii-Scheme/Proto/Header-Order/TLS/Connection-Requests` | `integrity/integrity.go`、`rules/context.go` | 同上;缺失时规则必须"不判定",未知不等于可疑 |
| 请求报告(JSON 数据报,`v: 1`) | `analyzer/report.go` 顶部注释 | 加字段可以;改含义要升 `reportVersion` |
| gossip 消息(`ProtocolVersion = 2`,HMAC-SHA512 签名) | `gossip/message.go` | 线上格式一变就升版本:不同版本的节点互相忽略 |
| cookie 令牌 `v3.<ts>.<sig>`,名字 `__torii_clearance`/`__torii_session_id` | `token/`、`check/captcha_cookie.go` | 改签名内容要升 `version`;旧 cookie 全部失效 |
| 检查名(`Torii-Reason`、`skip:` 目标、`torii_features`、列表名不能与之重名) | `feature/feature.go` | 改名会破坏用户配置和 nginx 配置 |
| 健康检查输出(`sliver=`、`reports_*`、`counter_untracked`) | `server/torii.go` | e2e 和运维脚本在读 |
| 事件日志行格式 | `logx/handler.go` | 用户的脚本在解析;值里有空格/引号/等号/不可打印字符时加引号,客户端内容不能另起一行 |
| 配置文件的键 | `config/model.go`、`config/site_rules_mapper.go` | 见第 7 节的同步清单 |

`tests/e2e/fixtures/` 也被 ngx_torii 仓库自己的测试直接使用,改夹具会影响那边。

## 7. 常见任务怎么做

### 新增或修改站点配置项(Server.yml)

1. `config/site_rules_mapper.go`:改对应的 `…Wrapper`(yaml 标签用 snake_case,能用 `validate` 标签就用),
   在 `map…Rule` 里做交叉校验并映射到运行时结构(`config/rules_model.go`)。错误信息以用户写的键开头
   (`scanner.hit_limit: …`),不要带出密钥的值。
2. 时长用 `time.Duration`(裸数字会被拒绝);限速用 `[]string` + `ratelimit.ParseRates`(有序,同窗口不可重复)。
3. 更新 `config_example/rules/default/Server.yml`(注释就是用户文档,保持同样详细的英文说明)。
4. 更新 `tests/e2e/fixtures/rules/Server.yml`;新增的是整段时还要加进 `config/helpers_test.go` 的
   `disabledSections` 和 `ruleSetWrapper.missingSections()`。
5. 影响 1.x 升级路径的写进 `MIGRATION.md` 和 `MIGRATION-zh_cn.md`;新功能写进两份 README 的特性列表。
   文档站在另一个仓库,在汇报里提醒维护者。

torii.yml 的新项同理:`config/model.go`(带 `validate` 标签)、`config/defaults.go`、`validateMainConfig`、
`config_example/torii.yml`、`tests/e2e/fixtures/torii.yml`。

### 新增一个检查

1. `feature/feature.go`:在常量里按执行位置插入,补 `definitions`(名字、是否可开关、是否可 skip)。
   注意开关位是 `uint16` 的 `1 << c`,检查总数不能超过 16。
2. `check/<name>.go`:实现检查函数;动作统一走 `applyAction`,封禁客户端用 `blockClient`(会同步给其他节点并写事件)。
3. `server/checker.go`:登记到 `checkFuncs`。
4. `config/`:`RuleSet` 加字段、`NewRuleSet` 给非 nil 默认值、`FeatureEnabled` 加分支,以及上一小节的全部步骤。
5. 需要计数器:`state/limiters.go` 的 `Limiters`(含 `all()`、`Resize`)和 `config.CounterWindows`。
6. 自定义规则要能读到它时,在 `rules/eval.go` 的 `fields` 里加 `torii.<name>` 字段。
7. 测试:`check/` 的单元测试、`server/` 的管线测试、`config/` 的加载测试,`tests/e2e/scenarios/` 加一组并登记到
   `test.sh` 的两个 `all=(…)` 列表、`lib.sh` 的 `FEATURE_NAMES`(只能在末尾追加,掩码位置不能变)和
   `tests/e2e/README.md` 的表格。

### 改扫描器特征库 / 浏览器完整性规则 / AI 爬虫清单

- scanner:规则写在 `scanner/scanner.go` 的 `Rules`(顺序即 `First()` 的匹配顺序),词表在 `signatures.go`,
  **全部小写**(请求在比较前已解码并转小写)。每条新特征都要在 `scanner_test.go` 里同时给出"该命中"和
  "长得像但不该命中"的例子;同步示例 `Server.yml` 里的分组说明。
- integrity:规则名加到 `Rules` 和 `finders`;自定义规则字段 `torii.browser_integrity.<rule>` 会自动出现。
  版本门槛(`currentChromium` 等)宁可保守:只判断"确定这个版本的浏览器一定会发"的东西。
- aibot:在 `bots` 里登记(训练类排在前面);有公开地址表的,在 `scripts/update-aibot-ranges.sh` 的 `sources`
  里加一行并运行脚本生成 `ranges/<name>.txt`。`ranges/*.txt` 是脚本生成的,不要手改。
  地址表必须是这个爬虫自己的才算数(几个各有固定 UA 的爬虫共用一张可以,如 `anthropic-bots`):运营方把它和
  其他服务混在一张表里公布时,按没有地址表登记。那些服务里可能有代理,会带着使用者自己的 User-Agent 来访问
  (如 Google 的网站翻译),任何人都能借它冒充该爬虫,跳过后面的全部检查。

### 自定义规则表达式

加字段改 `rules/eval.go`(`fields`/`mapFields`),取值逻辑放 `rules/context.go` 并做成惰性、只算一次;
与路径有关的字段用 `pathField` 声明,从 `ctx.spelling` 取,不能缓存:整条表达式对 URI 的每个形式各求值一次,
其中每个比较再对这个形式的各种写法求值(`compareNode`)。包着字段的新函数要实现 `ofPath`。
加函数改 `parser.go` 的 `parseCall`;加运算符要同时改 `operatorAliases` 和 `operatorsByKind`。
表达式在加载配置时编译并做类型检查,求值路径上不能有会失败的解析。更新示例 `Server.yml` 里
`custom_rules` 上方的字段清单。

## 8. 代码约定

- **语言**:代码、注释、日志、错误信息、提交信息都用英文;中文只出现在 `*-zh_cn.md` 和本文件。
- **注释**:写行为和原因,用完整的平实句子,尤其要写"为什么不那样做"和安全上的理由(仓库里随处是例子)。
  不写复述代码的注释。新增的导出标识符要有文档注释。
- **import**:模块名是 `server_torii`,内部包路径 `server_torii/internal/...`;标准库和内部包在一组,第三方另起一组(gofmt 排序)。
- **依赖**:尽量只用标准库。新增第三方依赖前先问;加了之后 `go mod tidy` 并提交 `go.mod`、`go.sum`。
- **日志**:只用 `logx`/`slog`,不用标准库 `log`、`fmt.Print`(启动前和 `-check-config` 写 stderr 除外)。
  节点事件 `rt.Log()`;与某个请求有关的 `rt.Event(req, level, msg, attrs…)` / `rt.Error(req, …)`;
  分析器用 `SiteLog(site).With("source", "traffic_analyzer")`。消息是不带句号的短语(说清"什么没发生、后果是什么"),细节放 key=value;
  级别含义见 `config_example/torii.yml`:error=需要处理,warn=降级但还在工作,info=没放行的请求和安装的规则,debug=其余。
  高频路径上的告警要限频(看 `gossip` 的 `noteOutboxFull`、`bot_verifier` 的 `noteRefusedLocked`)。
- **错误**:`fmt.Errorf("…: %w", err)` 包装;配置问题用 `errors.Join` 一次报全。不要 panic,
  除了"编进二进制的数据坏了"(`aibot.loadRanges`)和测试用的 `Must…`。
- **有界与不阻塞**:这是防 DDoS 的程序,任何由客户端输入增长的结构都要有上限,满了要有明确、可观测的退化行为
  (计数器满 → 不计数并累加 `Untracked`;队列满 → 丢弃并限频告警)。请求路径上不做无超时的网络调用,
  gossip/日志上报永不阻塞请求。
- **客户端输入不可信**:不进文件名(日志目录只用配置里的站点 ID)、不原样决定跳转目标
  (`validateInternalRedirectPath`)、比较签名用 `hmac.Equal`、域名匹配用后缀而不是子串(`hostInDomain`)。
  公开的示例密钥在加载时拒绝。
- **"未知不等于可疑"**:连接器没报的信息、解析不了的 UA、查不到的国家,都走"不判定"或站点的 `unknown_action`,
  不要默认拦截。低误报优先于高检出;新的检测默认建议用户先 `observe`。
- **测试**:与被测代码同包(可以测未导出函数),表驱动 + `t.Run`,`t.TempDir()`,时间用可注入的 `now`
  或直接调带时间参数的内部函数(如 `processBatchAt`),不要 `time.Sleep` 等真实窗口。
  日志断言用 `logx.To(&buf)`。配置测试用 `config/helpers_test.go` 的 `siteDirectory`/`completeServerRules`
  只写关心的段。测试里的密钥一律是明显的假值。改行为必须带测试;修 bug 先写能复现的测试。

## 9. 提交与分支

- 日常开发在 `dev`,功能分支 `feature/<name>`,通过 PR 合到 `master`(`master` 和 `dev` 的 push 都会跑 CI)。
- 提交信息用英文、Conventional Commits 前缀、小写祈使短句,例如
  `feat: detect vulnerability scanners with a built-in rule library`、`refactor: update AI crawler address lists with a shell script`。
- 提交只用维护者自己的 git 身份,**不加 `Co-Authored-By` 之类的 AI 署名行**。
- 只有被明确要求时才 commit / push;不要提交构建产物(`/server_torii`、`*.exe`)和 `tests/e2e/gossip/test_data.*/`。

## 10. 交付前自查

- [ ] `gofmt` 干净,`go vet ./...`、`golangci-lint run`、`go test ./...` 通过(能跑 `-race` 就跑)。
- [ ] 动了请求路径、配置、gossip、分析器或 e2e 脚本:在 Linux/WSL 跑了相关的 e2e 组,最好全量;没跑就明说没跑。
- [ ] 配置有变化:示例配置、e2e 夹具、`-check-config` 的报错信息、README/MIGRATION(中英两份)都同步了。
- [ ] 协议有变化(第 6 节):版本号升了,并在汇报里列出 ngx_torii 和文档站需要跟着改的地方。
- [ ] 新增的内存结构有上限,新增的日志不会被客户端刷屏。
