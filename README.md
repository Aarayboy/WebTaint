# WebTaint

WebTaint 是一个 Python Web 应用的静态污点分析工具。它找出用户输入未经处理就流入危险函数的地方，并给出完整的传播路径。

- 支持 Flask、Django，以及 aiohttp 的部分接口
- 检测六类漏洞：SQL 注入、命令注入、代码或模板注入、路径穿越、跨站脚本、不安全的反序列化
- 能跨函数、跨文件追踪，能识别转义函数和白名单校验
- 只读取源码，不执行被分析的程序；运行时没有第三方依赖

原理、实验和局限性见 **[项目报告](REPORT.md)**。

## 快速开始

需要 Python 3.11 或更高版本。

```bash
git clone https://github.com/Aarayboy/Web-.git webtaint
cd webtaint
python -m webtaint examples/demo_app
```

输出（节选）：

```text
[SQL 注入] examples/demo_app/db.py:10  connect().execute  (CWE-89)
  来源：request.args（examples/demo_app/app.py:16）
  传播路径：
    1. examples/demo_app/app.py:16  name = request.args.get("name", "")
    2. examples/demo_app/app.py:17  return {"rows": find_user(name)}
    3. examples/demo_app/db.py:8  def find_user(name):
    4. examples/demo_app/db.py:9  sql = "SELECT * FROM users WHERE name = '" + name + "'"
    5. examples/demo_app/db.py:10  return connect().execute(sql).fetchall()
  建议：使用参数化查询，不要拼接 SQL 字符串
```

示例程序有 5 个视图，其中 2 个有漏洞，另外 3 个分别用参数化查询、`shlex.quote` 和白名单做了防护。工具只报告有漏洞的 2 个。

## 使用方法

```bash
python -m webtaint 路径 [路径 ...]              # 分析文件或目录
python -m webtaint 路径 --format json           # 输出 JSON
python -m webtaint 路径 --exclude tests         # 跳过指定名字的目录或文件
python -m webtaint 路径 --rules my_rules.toml   # 追加自定义规则
```

也可以先运行 `pip install -e .`，之后直接使用 `webtaint` 命令。

| 退出码 | 含义 |
|---|---|
| 0 | 没有发现问题 |
| 1 | 发现问题，可以用来让持续集成失败 |
| 2 | 参数或规则文件有误 |

确认某条报告是误报后，在危险函数所在行末尾加上注释 `# webtaint: ignore` 即可忽略。

## 自定义规则

污点源、危险函数和净化函数都写在 TOML 文件里，增加新的漏洞类别不需要改代码。下面的规则检测服务端请求伪造，完整文件见 [examples/ssrf_rules.toml](examples/ssrf_rules.toml)：

```toml
[kinds.ssrf]
title = "服务端请求伪造"
cwe = "CWE-918"
advice = "只允许访问白名单中的主机"

[[sinks]]
kind = "ssrf"
names = ["requests.get", "requests.post"]
args = [0, "url"]
```

全部字段的说明见 [webtaint/default_rules.toml](webtaint/default_rules.toml)。

## 测试与实验

```bash
python -m unittest                      # 单元测试
python benchmark/run.py --no-bandit     # 53 个基准用例
pip install bandit==1.9.4
python benchmark/run.py                 # 加上与 Bandit 的对比
python benchmark/real.py                # 12 个真实开源项目，首次运行会下载源码
```

## 目录结构

```text
webtaint/              工具源码
  cfg.py               控制流图
  domain.py            抽象域
  solver.py            通用的工单算法
  analysis.py          转移函数、条件细化、函数摘要
  project.py           源码加载、名字解析、调用目标解析
  rules.py             规则加载
  default_rules.toml   默认规则
  report.py            传播路径还原与输出
  cli.py               命令行
tests/                 单元测试
benchmark/             基准用例和实验脚本
examples/              演示程序和自定义规则示例
REPORT.md              项目报告
```
