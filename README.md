# confscan

`confscan` 是一个用 C 编写的单文件 Confluence 侦察与漏洞评估工具，支持 Windows 和 Linux。它可以识别 Confluence、提取版本、匹配已知 CVE，并对指定漏洞执行可选的验证或利用操作。

仅用于授权靶场、安全研究和自有资产评估。未经授权扫描或利用他人系统可能违法。

## 功能

- 支持单个 URL、目标文件和 CIDR 网段。
- 支持多端口和多线程扫描。
- 使用非阻塞连接、 socket 收发超时和慢速目标超时放大。
- 支持 HTTP 301、302、303、307、308 重定向。
- 通过页面内容和响应头识别 Confluence，并提取版本号。
- 检查匿名空间访问、开放注册和安装向导状态。
- 使用响应头副作用探针验证 CVE-2022-26134 的 OGNL 表达式求值。
- 根据版本匹配 Confluence CVE，并区分版本推测与探针确认。
- 支持 CVE-2022-26134 命令执行和 CVE-2023-22515 管理员创建。
- 可将扫描结果保存为 CSV。
- 仅依赖系统 socket 和线程库，不需要第三方库。

当前仅支持明文 HTTP，不支持 TLS/HTTPS。

## 下载

Windows 和 Linux x86_64 的 UPX 压缩版本见 [Releases](https://github.com/13337356453/confscan/releases)。

## 构建

### Windows（MinGW）

```sh
gcc -O2 -o confscan.exe confscan.c -lws2_32
```

### Linux

```sh
gcc -O2 -o confscan confscan.c -lpthread
```

## 使用方法

```text
confscan -u URL [选项]
confscan -f FILE [选项]
confscan -r CIDR [选项]
```

### 扫描示例

扫描单个目标：

```sh
./confscan -u http://192.168.119.152:8090
```

扫描网段的多个端口：

```sh
./confscan -r 192.168.119.0/24 -p 8090,8080 -t 100
```

从文件读取目标并保存 CSV：

```sh
./confscan -f targets.txt -o results.csv
```

目标文件每行填写一个主机或 URL，空行和以 `#` 开头的行会被忽略：

```text
192.168.119.152
http://192.168.119.153:8090
# 注释
```

跳过额外探测，只进行识别和版本匹配：

```sh
./confscan -u http://192.168.119.152:8090 --no-probe
```

### 漏洞利用示例

对 CVE-2022-26134 执行 `id`：

```sh
./confscan -u http://192.168.119.152:8090 -e 26134 -c id
```

对 CVE-2023-22515 创建指定管理员：

```sh
./confscan -u http://192.168.119.152:8090 -e 22515 -U confpwn -P 'P@ssw0rd123'
```

利用操作会修改或控制目标系统，只应在明确授权的实验环境中使用。

## 参数

| 参数 | 说明 |
| --- | --- |
| `-u URL` | 单个 HTTP 目标 |
| `-f FILE` | 从文件读取目标 |
| `-r CIDR` | 扫描 CIDR 网段，单次最多展开 65536 个地址 |
| `-p PORTS` | 逗号分隔的端口列表，默认 `8090`，最多 32 个 |
| `-t N` | 并发线程数，默认 `50`，最大 `512` |
| `-w MS` | 超时时间，默认 `3000` 毫秒；空响应目标最多放大至 4 倍 |
| `-o FILE` | 输出 CSV 文件 |
| `-v` | 显示连接失败等详细信息 |
| `-vv` | 额外输出原始 HTTP 请求和调试信息 |
| `--no-probe` | 跳过匿名访问、注册、安装向导和 OGNL 探测 |
| `--no-color` | 禁用 ANSI 颜色 |
| `-e MODE` | 扫描后执行利用：`26134` 或 `22515` |
| `-c CMD` | CVE-2022-26134 要执行的命令，默认 `id` |
| `-U USER` | CVE-2023-22515 的管理员用户名，默认 `confpwn` |
| `-P PASS` | CVE-2023-22515 的管理员密码，默认 `P@ssw0rd123` |
| `-h`, `--help` | 显示帮助 |

## CVE 匹配范围

| CVE | 类型 |
| --- | --- |
| CVE-2019-3396 | Widget Connector 服务端模板注入与远程代码执行 |
| CVE-2021-26084 | OGNL 注入与未授权远程代码执行 |
| CVE-2022-26134 | URI OGNL 注入与未授权远程代码执行 |
| CVE-2023-22515 | 访问控制缺陷与管理员创建 |
| CVE-2023-22518 | 授权校验缺陷与实例接管 |
| CVE-2023-22527 | 模板注入与未授权远程代码执行 |
| CVE-2024-21683 | 需要管理员权限的 i18n 导入远程代码执行 |

版本匹配结果表示目标版本处于工具内置的受影响范围内，不等于漏洞已经确认。输出标记含义如下：

- `version only - unverified`：仅根据版本判断，未进行实际漏洞验证。
- `version only - probe did not fire`：版本命中，但 CVE-2022-26134 探针未确认。
- `probe confirmed`：目标响应中出现了探针设置的 `X-Confscan` 响应头，确认 OGNL 表达式已求值。

## 输出

终端输出包含目标地址、Confluence 版本、部署类型、探测状态、CVE 匹配结果和扫描汇总。

CSV 文件包含以下字段：

```text
host,port,version,anon,signup,setup_open,ognl,cves
```

其中 `cves` 使用空格分隔多个 CVE 编号。无法识别的版本以空字段表示。
