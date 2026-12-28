# csu-dk-reforged

CSU 打卡服务新版适配（基于 [HoshizukiMio/csu_dk](https://github.com/HoshizukiMio/csu_dk) / [barkure/csu_dk](https://github.com/barkure/csu_dk)）。用户通过邮箱验证码登录，添加并验证学号后，系统自动完成每日打卡。

适配新版中南大学智慧学工 H5 / 小程序协议，支持双通道登录（`h5` / `xcx`）、登录态失效自动补登、`sfmdk` 免打卡、`bxwz` 不限位置及上游限流处理。

基于 Python 3.14+、FastAPI、SQLite、Jinja2 和 htmx。

## 启动

```bash
uv sync
cp .env.example .env
uv run python -m app
```

配置见 [`.env.example`](.env.example)。

## 项目结构

```text
.
├── app/
│   ├── main.py / ui.py        API 与网页入口
│   ├── accounts.py / auth.py  账号管理与邮箱登录
│   ├── checkin.py             学校登录与打卡
│   ├── scheduler.py           自动调度与重试
│   ├── stats.py               公开统计
│   ├── buildings.py           楼栋定位与坐标缓存
│   ├── db.py / schema.sql     数据访问与表结构
│   ├── config.py / crypto.py  配置与凭据加密
│   ├── csu/                   学校接口客户端
│   ├── templates/             页面与邮件模板
│   └── static/                样式与脚本
├── test/                      测试
└── tools/                     工具
```

## 测试

```bash
uv run pytest
uv run ruff check .
```

## 致谢

- 原项目 [barkure/csu_dk](https://github.com/barkure/csu_dk)
- CAS 登录流程参考自 [@Dislink](https://github.com/Dislink)
- 管理界面使用 [htmx 4.0.0](https://htmx.org/)（MIT License）

## 许可证

[MIT](LICENSE)
