# WebTaint

WebTaint 是一个 Python Web 应用的静态污点分析工具。它找出用户输入未经处理就流入危险函数的地方，并展示一条代表性的传播路径。

- 支持 Flask、Django，以及 aiohttp 的部分接口
- 检测六类漏洞：SQL 注入、命令注入、代码或模板注入、路径穿越、跨站脚本、不安全的反序列化
- 能跨函数、跨文件追踪，能识别转义函数和白名单校验
- 只读取源码，不执行被分析的程序；运行时没有第三方依赖

原理、实验和局限性见 **[项目报告](REPORT.md)**。

## 快速开始

需要 Python 3.11 或更高版本。以下命令适用于 Linux 和 WSL。运行工具本身无需安装第三方包，虚拟环境用于隔离可选依赖。

```bash
git clone https://github.com/Aarayboy/WebTaint.git
cd WebTaint
python3 -m venv .venv
source .venv/bin/activate
python3 -m webtaint examples/demo_app
```

示例预期发现 2 个问题并返回退出码 1。若 Ubuntu 上创建虚拟环境时提示缺少 venv，请先安装对应版本的 `python3-venv`。输出节选如下。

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
python3 -m webtaint 路径 [路径 ...]              # 分析文件或目录
python3 -m webtaint 路径 --format json           # 输出 JSON
python3 -m webtaint 路径 --exclude tests         # 跳过指定名字的目录或文件
python3 -m webtaint 路径 --rules my_rules.toml   # 追加自定义规则
```

也可以在虚拟环境中运行 `python3 -m pip install -e .`，之后直接使用 `webtaint` 命令。

| 退出码 | 含义 |
|---|---|
| 0 | 至少分析了一个文件，在已分析部分未发现问题 |
| 1 | 发现问题，可以用来让持续集成失败 |
| 2 | 参数或规则文件有误，或没有成功分析任何文件（含空目录） |

多个输入根目录中的同名文件分别分析，同一文件按绝对路径去重。导入优先在当前根目录查找，有歧义时放弃解析该目标。

单个文件解析失败或单个函数超出递归限制时，工具继续分析其余内容。自动化检查可读取 JSON 的 `stats.skipped` 和 `stats.skipped_functions` 判断结果是否完整。发现多个来源时只展开一条代表路径，跨函数调用最多展开 8 层。文本和 JSON 都会在截断位置注明“调用超过 8 层，已省略”。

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
python3 -m unittest                       # 单元测试
python3 benchmark/run.py --no-bandit      # 53 个自建用例与消融实验
python3 -m pip install bandit==1.9.4
python3 benchmark/run.py                  # 包含 50 个共同范围用例的对照表
python3 -m benchmark.verify_results       # 离线核对归档和判定表
```

[自建用例运行记录](benchmark/results/baseline.txt)包含完整对照表和误报、漏报清单。[真实项目实验](benchmark/results/README.md)采用 WebTaint `660dfb8` 的 12 份脱敏结果。判定表中的 27 条 Bandit 报警仍为“未判定”，其他标签尚未经过人工复核。

本次重扫记录的命令为 `python3 benchmark/real.py`。仅核对已归档的数据时，运行上面的离线校验即可。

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
  results/             脱敏输出、判定表和数据来源
examples/              演示程序和自定义规则示例
REPORT.md              项目报告
```
