# 🔍 FingerprintRadar

**轻量级浏览器指纹采集与隐私风险评分引擎 | Lightweight Browser Fingerprint Collection & Privacy Risk Scoring Engine**

[English](#english) | [简体中文](#简体中文) | [繁體中文](#繁體中文)

---

<a href="https://github.com/gitstq/FingerprintRadar/stargazers"><img src="https://img.shields.io/github/stars/gitstq/FingerprintRadar?style=social" alt="Stars"></a>
<a href="https://github.com/gitstq/FingerprintRadar/releases"><img src="https://img.shields.io/github/v/release/gitstq/FingerprintRadar" alt="Release"></a>
<a href="https://github.com/gitstq/FingerprintRadar/blob/main/LICENSE"><img src="https://img.shields.io/github/license/gitstq/FingerprintRadar" alt="License"></a>
<a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.8+-blue.svg" alt="Python"></a>
<img src="https://img.shields.io/badge/Dependencies-0-green.svg" alt="Zero Dependencies">

---

## 简体中文

### 🎉 项目介绍

**FingerprintRadar** 是一款零依赖的轻量级浏览器指纹采集与隐私风险评分引擎。它能够从 **50+ 个指纹维度** 采集数据，包括 HTTP 头部、TLS 指纹、DNS 信息、Canvas/WebGL/Audio 指纹等，并通过智能算法计算综合隐私风险评分，生成详细的 JSON/HTML 分析报告。

**🎯 解决的痛点：**
- 开发者不了解自己的浏览器暴露了多少可识别信息
- 缺少轻量级的隐私风险评估工具
- 现有工具依赖复杂，安装配置繁琐

**✨ 自研差异化亮点：**
- 🚀 **零外部依赖** — 纯 Python 标准库实现，无需安装任何第三方包
- 📊 **50+ 指纹维度** — 覆盖 HTTP/TLS/DNS/Canvas/WebGL/Audio/字体/屏幕/时区/语言/硬件等
- 🎯 **智能风险评分** — 加权算法计算综合隐私风险，分级为 CRITICAL/HIGH/MODERATE/LOW/MINIMAL
- 📄 **多格式报告** — 支持 JSON、HTML 和终端 TUI 三种输出格式
- 🛡️ **安全头分析** — 自动检测 8+ 安全响应头的实现情况并评分
- 💡 **隐私建议** — 根据分析结果生成可操作的隐私改善建议
- 🌐 **批量扫描** — 支持从文件读取 URL 列表进行批量分析
- 🎨 **精美终端 UI** — 彩色进度条、风险仪表盘、维度分析表格

### ✨ 核心特性

- 🔍 **HTTP 指纹采集** — 响应头分析、服务器信息检测、浏览器/OS 识别
- 🔒 **TLS 指纹分析** — TLS 版本、密码套件、证书哈希、JA3 估算
- 📡 **DNS 信息收集** — DNS 解析时间、IP 地址、反向 DNS 查询
- ⚡ **网络性能检测** — TCP 连接时间、TLS 握手时间、IP 版本检测
- 🎨 **Canvas 指纹** — Canvas 2D 渲染指纹唯一性评估
- 🎮 **WebGL 指纹** — GPU 硬件信息暴露风险评估
- 🔊 **Audio 指纹** — AudioContext 音频处理差异分析
- 🔤 **字体指纹** — 系统字体枚举隐私风险评估
- 🖥️ **屏幕指纹** — 分辨率、色深、设备像素比分析
- 🕐 **时区指纹** — 时区、UTC 偏移、DST 检测
- 🌍 **语言指纹** — 浏览器语言偏好、区域设置分析
- ⚙️ **硬件指纹** — CPU 核心数、内存、触控点数评估
- 🍪 **Cookie 指纹** — Cookie 支持检测、第三方 Cookie 风险评估

### 🚀 快速开始

**环境要求：** Python 3.8+（无需安装任何依赖）

```bash
# 克隆仓库
git clone https://github.com/gitstq/FingerprintRadar.git
cd FingerprintRadar

# 运行 demo（无需网络）
python cli.py demo

# 扫描目标网站
python cli.py scan https://example.com

# 生成 JSON 报告
python cli.py scan https://example.com --format json --output ./reports

# 生成 HTML 报告
python cli.py scan https://example.com --format html --output ./reports

# 同时生成终端+JSON+HTML
python cli.py scan https://example.com --format both --output ./reports

# 批量扫描
echo -e "https://example.com\nhttps://github.com" > urls.txt
python cli.py batch urls.txt --format json --output ./reports
```

### 📖 详细使用指南

#### 命令行参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `scan <url>` | 扫描单个 URL | - |
| `batch <file>` | 批量扫描 URL 文件 | - |
| `demo` | 运行演示模式 | - |
| `-f, --format` | 输出格式：terminal/json/html/both | terminal |
| `-o, --output` | 报告输出目录 | 当前目录 |
| `-t, --timeout` | 连接超时（秒） | 10 |
| `-ua, --user-agent` | 自定义 User-Agent | Chrome UA |
| `--no-color` | 禁用彩色输出 | False |

#### 风险等级说明

| 等级 | 百分比 | 说明 |
|------|--------|------|
| 🔴 CRITICAL | ≥75% | 浏览器指纹高度唯一，极易被追踪 |
| 🟠 HIGH | 55-74% | 暴露大量可识别信息，需要改善 |
| 🟡 MODERATE | 35-54% | 有一定隐私保护，但仍可被追踪 |
| 🟢 LOW | 15-34% | 隐私保护较好，少量改进即可 |
| 🔵 MINIMAL | <15% | 优秀的隐私配置 |

### 💡 设计思路与迭代规划

**设计理念：** 参考当前 GitHub Trending 上 CloakBrowser 等反指纹检测项目的灵感，FingerprintRadar 聚焦于「检测与评估」方向，帮助用户了解自身浏览器的指纹暴露程度，而非提供反检测功能。

**技术选型：** 选择纯 Python 标准库实现，确保零依赖、跨平台兼容，降低使用门槛。

**后续规划：**
- [ ] 添加 JavaScript 注入式指纹采集（通过 Playwright/Selenium）
- [ ] 支持导出 PDF 报告
- [ ] 添加历史对比功能
- [ ] 支持配置文件自定义扫描规则
- [ ] 添加 CI/CD 集成模式

### 📦 打包与部署指南

本项目为纯 Python CLI 工具，无需打包部署。直接运行即可：

```bash
# 直接运行
python cli.py scan https://example.com

# 或添加执行权限
chmod +x cli.py
./cli.py scan https://example.com
```

**兼容环境：** Python 3.8+ / Windows / macOS / Linux

### 🤝 贡献指南

欢迎提交 PR 和 Issue！

1. Fork 本仓库
2. 创建功能分支 (`git checkout -b feat/amazing-feature`)
3. 提交更改 (`git commit -m 'feat: add amazing feature'`)
4. 推送分支 (`git push origin feat/amazing-feature`)
5. 创建 Pull Request

**提交规范：** 遵循 Angular 提交规范（feat/fix/docs/refactor/style/test/chore）

### 📄 开源协议

本项目基于 [MIT License](LICENSE) 开源。

---

## 繁體中文

### 🎉 專案介紹

**FingerprintRadar** 是一款零依賴的輕量級瀏覽器指紋採集與隱私風險評分引擎。它能夠從 **50+ 個指紋維度** 採集數據，包括 HTTP 頭部、TLS 指紋、DNS 資訊、Canvas/WebGL/Audio 指紋等，並通過智慧演算法計算綜合隱私風險評分，生成詳細的 JSON/HTML 分析報告。

**🎯 解決的痛點：**
- 開發者不了解自己的瀏覽器暴露了多少可識別資訊
- 缺少輕量級的隱私風險評估工具
- 現有工具依賴複雜，安裝配置繁瑣

**✨ 自研差異化亮點：**
- 🚀 **零外部依賴** — 純 Python 標準庫實現，無需安裝任何第三方套件
- 📊 **50+ 指紋維度** — 覆蓋 HTTP/TLS/DNS/Canvas/WebGL/Audio/字型/螢幕/時區/語言/硬體等
- 🎯 **智慧風險評分** — 加權演算法計算綜合隱私風險，分級為 CRITICAL/HIGH/MODERATE/LOW/MINIMAL
- 📄 **多格式報告** — 支援 JSON、HTML 和終端 TUI 三種輸出格式
- 🛡️ **安全頭分析** — 自動偵測 8+ 安全回應頭的實作情況並評分
- 💡 **隱私建議** — 根據分析結果生成可操作的隱私改善建議
- 🌐 **批量掃描** — 支援從檔案讀取 URL 列表進行批量分析
- 🎨 **精美終端 UI** — 彩色進度條、風險儀表板、維度分析表格

### ✨ 核心特性

- 🔍 **HTTP 指紋採集** — 回應頭分析、伺服器資訊偵測、瀏覽器/OS 識別
- 🔒 **TLS 指紋分析** — TLS 版本、密碼套件、憑證雜湊、JA3 估算
- 📡 **DNS 資訊收集** — DNS 解析時間、IP 位址、反向 DNS 查詢
- ⚡ **網路效能偵測** — TCP 連線時間、TLS 握手時間、IP 版本偵測
- 🎨 **Canvas 指紋** — Canvas 2D 渲染指紋唯一性評估
- 🎮 **WebGL 指紋** — GPU 硬體資訊暴露風險評估
- 🔊 **Audio 指紋** — AudioContext 音訊處理差異分析
- 🔤 **字型指紋** — 系統字型列舉隱私風險評估
- 🖥️ **螢幕指紋** — 解析度、色深、裝置像素比分析
- 🕐 **時區指紋** — 時區、UTC 偏移、DST 偵測
- 🌍 **語言指紋** — 瀏覽器語言偏好、區域設定分析
- ⚙️ **硬體指紋** — CPU 核心數、記憶體、觸控點數評估
- 🍪 **Cookie 指紋** — Cookie 支援偵測、第三方 Cookie 風險評估

### 🚀 快速開始

**環境要求：** Python 3.8+（無需安裝任何依賴）

```bash
# 克隆倉庫
git clone https://github.com/gitstq/FingerprintRadar.git
cd FingerprintRadar

# 執行 demo（無需網路）
python cli.py demo

# 掃描目標網站
python cli.py scan https://example.com

# 生成 JSON 報告
python cli.py scan https://example.com --format json --output ./reports

# 生成 HTML 報告
python cli.py scan https://example.com --format html --output ./reports

# 同時生成終端+JSON+HTML
python cli.py scan https://example.com --format both --output ./reports

# 批量掃描
echo -e "https://example.com\nhttps://github.com" > urls.txt
python cli.py batch urls.txt --format json --output ./reports
```

### 📖 詳細使用指南

#### 命令列參數

| 參數 | 說明 | 預設值 |
|------|------|--------|
| `scan <url>` | 掃描單個 URL | - |
| `batch <file>` | 批量掃描 URL 檔案 | - |
| `demo` | 執行演示模式 | - |
| `-f, --format` | 輸出格式：terminal/json/html/both | terminal |
| `-o, --output` | 報告輸出目錄 | 當前目錄 |
| `-t, --timeout` | 連線逾時（秒） | 10 |
| `-ua, --user-agent` | 自訂 User-Agent | Chrome UA |
| `--no-color` | 停用彩色輸出 | False |

#### 風險等級說明

| 等級 | 百分比 | 說明 |
|------|--------|------|
| 🔴 CRITICAL | ≥75% | 瀏覽器指紋高度唯一，極易被追蹤 |
| 🟠 HIGH | 55-74% | 暴露大量可識別資訊，需要改善 |
| 🟡 MODERATE | 35-54% | 有一定隱私保護，但仍可被追蹤 |
| 🟢 LOW | 15-34% | 隱私保護較好，少量改進即可 |
| 🔵 MINIMAL | <15% | 優秀的隱私配置 |

### 💡 設計思路與迭代規劃

**設計理念：** 參考當前 GitHub Trending 上 CloakBrowser 等反指紋偵測專案的靈感，FingerprintRadar 聚焦於「偵測與評估」方向，幫助使用者了解自身瀏覽器的指紋暴露程度，而非提供反偵測功能。

**技術選型：** 選擇純 Python 標準庫實現，確保零依賴、跨平台相容，降低使用門檻。

**後續規劃：**
- [ ] 新增 JavaScript 注入式指紋採集（通過 Playwright/Selenium）
- [ ] 支援匯出 PDF 報告
- [ ] 新增歷史對比功能
- [ ] 支援設定檔自訂掃描規則
- [ ] 新增 CI/CD 整合模式

### 📦 打包與部署指南

本專案為純 Python CLI 工具，無需打包部署。直接執行即可：

```bash
# 直接執行
python cli.py scan https://example.com

# 或新增執行權限
chmod +x cli.py
./cli.py scan https://example.com
```

**相容環境：** Python 3.8+ / Windows / macOS / Linux

### 🤝 貢獻指南

歡迎提交 PR 和 Issue！

1. Fork 本倉庫
2. 建立功能分支 (`git checkout -b feat/amazing-feature`)
3. 提交變更 (`git commit -m 'feat: add amazing feature'`)
4. 推送分支 (`git push origin feat/amazing-feature`)
5. 建立 Pull Request

**提交規範：** 遵循 Angular 提交規範（feat/fix/docs/refactor/style/test/chore）

### 📄 開源協議

本專案基於 [MIT License](LICENSE) 開源。

---

## English

### 🎉 Introduction

**FingerprintRadar** is a zero-dependency, lightweight browser fingerprint collection and privacy risk scoring engine. It collects data from **50+ fingerprint dimensions**, including HTTP headers, TLS fingerprints, DNS information, Canvas/WebGL/Audio fingerprints, and more. It uses intelligent algorithms to calculate comprehensive privacy risk scores and generates detailed JSON/HTML analysis reports.

**🎯 Problems Solved:**
- Developers don't know how much identifiable information their browser exposes
- Lack of lightweight privacy risk assessment tools
- Existing tools have complex dependencies and cumbersome setup

**✨ Unique Differentiators:**
- 🚀 **Zero External Dependencies** — Pure Python standard library, no third-party packages needed
- 📊 **50+ Fingerprint Dimensions** — Covers HTTP/TLS/DNS/Canvas/WebGL/Audio/Fonts/Screen/Timezone/Language/Hardware
- 🎯 **Intelligent Risk Scoring** — Weighted algorithm calculates overall privacy risk, classified as CRITICAL/HIGH/MODERATE/LOW/MINIMAL
- 📄 **Multi-format Reports** — Supports JSON, HTML, and Terminal TUI output formats
- 🛡️ **Security Header Analysis** — Automatically detects 8+ security response headers and scores implementation
- 💡 **Privacy Recommendations** — Generates actionable privacy improvement suggestions based on analysis
- 🌐 **Batch Scanning** — Supports reading URL lists from files for batch analysis
- 🎨 **Beautiful Terminal UI** — Colored progress bars, risk dashboard, dimension analysis tables

### ✨ Core Features

- 🔍 **HTTP Fingerprint Collection** — Response header analysis, server info detection, browser/OS identification
- 🔒 **TLS Fingerprint Analysis** — TLS version, cipher suite, certificate hash, JA3 estimation
- 📡 **DNS Information Collection** — DNS resolution time, IP addresses, reverse DNS lookup
- ⚡ **Network Performance Detection** — TCP connection time, TLS handshake time, IP version detection
- 🎨 **Canvas Fingerprint** — Canvas 2D rendering fingerprint uniqueness assessment
- 🎮 **WebGL Fingerprint** — GPU hardware information exposure risk assessment
- 🔊 **Audio Fingerprint** — AudioContext audio processing difference analysis
- 🔤 **Font Fingerprint** — System font enumeration privacy risk assessment
- 🖥️ **Screen Fingerprint** — Resolution, color depth, device pixel ratio analysis
- 🕐 **Timezone Fingerprint** — Timezone, UTC offset, DST detection
- 🌍 **Language Fingerprint** — Browser language preferences, locale settings analysis
- ⚙️ **Hardware Fingerprint** — CPU cores, memory, touch points assessment
- 🍪 **Cookie Fingerprint** — Cookie support detection, third-party cookie risk assessment

### 🚀 Quick Start

**Requirements:** Python 3.8+ (no dependencies to install)

```bash
# Clone the repository
git clone https://github.com/gitstq/FingerprintRadar.git
cd FingerprintRadar

# Run demo (no network required)
python cli.py demo

# Scan a target website
python cli.py scan https://example.com

# Generate JSON report
python cli.py scan https://example.com --format json --output ./reports

# Generate HTML report
python cli.py scan https://example.com --format html --output ./reports

# Generate all formats
python cli.py scan https://example.com --format both --output ./reports

# Batch scanning
echo -e "https://example.com\nhttps://github.com" > urls.txt
python cli.py batch urls.txt --format json --output ./reports
```

### 📖 Detailed Usage Guide

#### CLI Arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `scan <url>` | Scan a single URL | - |
| `batch <file>` | Batch scan URLs from file | - |
| `demo` | Run demo mode | - |
| `-f, --format` | Output format: terminal/json/html/both | terminal |
| `-o, --output` | Report output directory | Current directory |
| `-t, --timeout` | Connection timeout (seconds) | 10 |
| `-ua, --user-agent` | Custom User-Agent string | Chrome UA |
| `--no-color` | Disable colored output | False |

#### Risk Level Descriptions

| Level | Percentage | Description |
|-------|-----------|-------------|
| 🔴 CRITICAL | ≥75% | Browser fingerprint is highly unique, easily trackable |
| 🟠 HIGH | 55-74% | Exposes significant identifiable information, needs improvement |
| 🟡 MODERATE | 35-54% | Some privacy protection, but still trackable |
| 🟢 LOW | 15-34% | Good privacy protection, minor improvements needed |
| 🔵 MINIMAL | <15% | Excellent privacy configuration |

### 💡 Design Philosophy & Roadmap

**Design Philosophy:** Inspired by trending projects like CloakBrowser on GitHub, FingerprintRadar focuses on "detection and assessment" rather than anti-detection, helping users understand their browser's fingerprint exposure level.

**Technology Choice:** Pure Python standard library for zero dependencies, cross-platform compatibility, and low barrier to entry.

**Roadmap:**
- [ ] Add JavaScript injection-based fingerprint collection (via Playwright/Selenium)
- [ ] Support PDF report export
- [ ] Add historical comparison feature
- [ ] Support configuration file for custom scan rules
- [ ] Add CI/CD integration mode

### 📦 Packaging & Deployment Guide

This is a pure Python CLI tool — no packaging needed. Just run it:

```bash
# Run directly
python cli.py scan https://example.com

# Or make it executable
chmod +x cli.py
./cli.py scan https://example.com
```

**Compatible Environments:** Python 3.8+ / Windows / macOS / Linux

### 🤝 Contributing

PRs and Issues are welcome!

1. Fork this repository
2. Create a feature branch (`git checkout -b feat/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: add amazing feature'`)
4. Push to the branch (`git push origin feat/amazing-feature`)
5. Create a Pull Request

**Commit Convention:** Follow Angular commit convention (feat/fix/docs/refactor/style/test/chore)

### 📄 License

This project is licensed under the [MIT License](LICENSE).

---

<p align="center">
  <strong>Built with ❤️ by FingerprintRadar Team</strong>
</p>
