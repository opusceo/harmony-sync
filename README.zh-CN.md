<img src="app/AppScope/resources/base/media/app_icon.png" width="72" alt="Harmony Sync">

# Harmony Sync

[![Host checks](https://github.com/opusceo/harmony-sync/actions/workflows/host.yml/badge.svg?branch=main)](https://github.com/opusceo/harmony-sync/actions/workflows/host.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![AtomGit mirror](https://img.shields.io/badge/mirror-AtomGit-c71d23)](https://atomgit.com/gcw_NydHJIdP/harmony-sync)

[English](README.md) · [中文内测指南](docs/beta/ZH.md) · [参与开发](CONTRIBUTING.md)

通过家里的 Wi-Fi，把鸿蒙手机上的一个文件夹单向备份到电脑。Harmony Sync 使用 ArkTS 实现 [Syncthing 区块交换协议（BEP v1）](https://docs.syncthing.net/specs/bep-v1.html)，直接连接电脑上的 Syncthing。文件无需经过云端，也不需要在手机上运行 Go 内核。

## 招募 1–2 位鸿蒙 NEXT 真机测试志愿者

**0.0.1 是封闭内测候选版本，暂未提供公开安装包。** 目前使用 OpenHarmony API 23 构建，目标架构为 ARM64。能否在具体的华为手机上安装，仍需真机确认。

如果你有鸿蒙 NEXT 手机，电脑上安装了 Syncthing 1.27.2 或 2.1.2，欢迎[报名参加测试](https://github.com/opusceo/harmony-sync/issues/new?template=volunteer.md)。公开留言只需提供手机型号和系统版本。请勿上传设备 ID、日志、截图或联系方式。请等待私下邀请和安装确认。

<p>
  <img src="docs/screenshots/backup-zh.jpeg" width="245" alt="选择文件夹前的备份页面">
  <img src="docs/screenshots/settings-zh.jpeg" width="245" alt="语言设置及内测说明">
</p>

_OpenHarmony API 23 模拟器截图 · 独立测试版本 · 尚未选择文件夹_

## 如何备份

1. 首次启动默认为英文。在 **Settings → Language** 中选择简体中文。部分备份结果摘要仍显示英文。
2. 在备份页面设置电脑。局域网发现功能可以帮你填写连接信息。配对前，请在电脑上核对完整的设备 ID。应用会固定对端 TLS 证书指纹。
3. 在电脑上新建一个空的“仅接收”文件夹，只与这台手机共享。在手机上选择仅含测试文件的目录，手动开始备份并保持应用在前台。
4. 在电脑上核对文件数量、大小和 SHA-256。手机显示已提供文件并不能证明电脑已完整接收。

**仅使用可丢弃的副本，切勿使用个人照片或真实备份。** 本次测试不支持子目录、加密文件夹、反向同步、中继或定时任务。最多保留 16 代记录，部分中途取消的操作也会占用名额。

## 验证进度

- 开发电脑上已通过 191 项 Python 测试。另有使用平台模拟接口的 Node.js 测试。
- 早期 x86_64 模拟器实验已验证向上述两个版本的 Syncthing 传输测试文件、拒绝证书不匹配的连接和进程重启场景。
- 真机仍需验证安装、系统文件夹选择器、重启后的目录权限以及完整备份流程。

[架构说明](docs/ARCHITECTURE.md) · [安全问题](SECURITY.md) · [更新记录](CHANGELOG.md) · [GitHub](https://github.com/opusceo/harmony-sync) · [AtomGit](https://atomgit.com/gcw_NydHJIdP/harmony-sync)

本项目由独立开发者维护，采用 [Apache-2.0](LICENSE) 许可证。详见 [NOTICE](NOTICE)。
