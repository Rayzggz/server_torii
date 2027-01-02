# ⛩️ Server Torii

High-performance distributed lightweight DDoS mitigation software.

English | [简体中文](README-zh_cn.md)

<img src="https://github.com/user-attachments/assets/c78d708e-4936-4aa4-8fea-8cb5287e8acf" width="400" alt="" />
<img src="https://github.com/user-attachments/assets/f39a886a-2745-4de8-b8db-6f6412997fd9" width="400" alt="" />

## ⭐ Features

* Easy to integrate with existing Nginx or OpenResty
* Distribute Compatible
* HTTP FLOOD Mitigation
* CAPTCHA Challenge
* Crawlers Verification (search engines by DNS, AI crawlers by the addresses their operators publish, or blocked by purpose or by name)
* Browser Integrity Check (requests that cannot have come from the browser their User-Agent names)
* Scanner Detection (a built-in library of the requests vulnerability scanners send, each group with its own action)
* Custom Error Page 
* External Mitigation (using services such as Cloudflare for mitigation)
* IP Address Block List  
* IP Address Allow List  
* URL Block List (a blocked path stays blocked when it is spelled `//admin`, `/%61dmin` or `/x/../admin`)
* URL Allow List (applies to the path nginx serves as well, so `/api/../account` is not let off for `/api/`)
* Custom Rules (Cloudflare-style expressions on IP, country, URI, Referer, User-Agent, headers and cookies; a path is matched however it is spelled)

## ⬆️ Upgrading from 1.x

2.0 is not compatible with 1.x. See the [migration guide](MIGRATION.md).

## 🔧 Documents

https://rayzggz.github.io/server_torii-docs/

If you cannot access the above link, please visit:

https://server-torii-docs.ranfu.net/

https://server-torii-docs.pages.dev/
