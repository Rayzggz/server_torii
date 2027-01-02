# ⛩️ Server Torii

高性能、分布式、轻量的 DDoS 缓解清洗程序

[English](README.md) | 简体中文

<img src="https://github.com/user-attachments/assets/c78d708e-4936-4aa4-8fea-8cb5287e8acf" width="400" alt="" />
<img src="https://github.com/user-attachments/assets/f39a886a-2745-4de8-b8db-6f6412997fd9" width="400" alt="" />

## ⭐ 特性

* 易于与现有的 Nginx 或 OpenResty 集成
* 支持分布式部署
* CC 攻击缓解
* CAPTCHA 质询
* 爬虫验证（搜索引擎用 DNS 核验，AI 爬虫按运营方公布的地址核验，也可以按用途或名字直接屏蔽）
* 浏览器完整性检查（识别不可能来自其 User-Agent 所称浏览器的请求）
* 扫描器识别（内置漏洞扫描器请求特征库，可按分组或单条规则设置动作）
* 自定义错误页面
* 跳转外部清洗（借助 Cloudflare 等服务清洗）
* IP 地址阻止列表 
* IP 地址允许列表
* URL 阻止列表（路径写成 `//admin`、`/%61dmin`、`/x/../admin` 也照样阻止）
* URL 允许列表（同时比对 nginx 实际使用的路径，`/api/../account` 不会因为 `/api/` 而放行）
* 自定义规则（类 Cloudflare 表达式，可匹配 IP、国家、URI、Referer、User-Agent、请求头和 Cookie；路径换种写法也能匹配）

## ⬆️ 从 1.x 升级

2.0 与 1.x 不兼容,请看[迁移指南](MIGRATION-zh_cn.md)。

## 🔧 文档

https://rayzggz.github.io/server_torii-docs/zh/


如果你无法访问上述链接，请访问：

https://server-torii-docs.ranfu.net/zh/

https://server-torii-docs.pages.dev/zh/