# 基于 OpenSSL 的 Linux 点到点安全聊天系统

可直接运行的 Python 命令行项目。双方通过一条 TLS 1.3 连接直接聊天，执行客户端与服务器双向证书认证，各自在本地保存使用独立口令加密的记录。

## 1. 对应需求

| 要求 | 本项目实现 |
| --- | --- |
| Linux 开发 | Python 3.10+；使用 Linux 终端、文件权限和文件锁 |
| 点到点模式 | Alice 与 Bob 直接连接；一端监听、一端连接；两端均可同时收发，无中转服务器 |
| OpenSSL 安全套接字 | Python `ssl` 调用 OpenSSL，严格使用 TLS 1.3 |
| 客户端服务器双向认证 | 双方都提交证书，校验信任链、有效期、证书用途；连接端校验服务端名称；双方额外核对预先分发的指定对端证书 SHA-256 指纹 |
| 聊天记录本地加密、口令查看 | scrypt 派生 256 位密钥，AES-256-GCM 逐条加密，正确口令才能查看；同时检测记录篡改、删除和顺序变化 |

“服务器”是其中一个聊天终端的监听角色。双方角色可以交换。此版本为文本终端应用，支持中文，不含群聊与文件传输。

## 2. 安装环境

在 Ubuntu 22.04 / 24.04 等 Linux 上执行。建议使用 Python 3.10 以上、OpenSSL 3.x。这里的两条 `sudo apt` 命令只用于安装依赖，聊天程序本身使用普通用户运行。

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip openssl unzip

unzip securechat-openssl.zip
cd securechat-openssl
bash scripts/setup.sh
```

检查实际使用的 OpenSSL：

```bash
openssl version
.venv/bin/python -c 'import ssl; print(ssl.OPENSSL_VERSION)'
.venv/bin/python -m securechat --version
```

`openssl` 命令和 Python 的 `ssl` 可能链接不同补丁版本的 OpenSSL，这是正常的。运行环境必须支持 TLS 1.3。Python 依赖只有 `cryptography`，安装脚本不会修改系统网络或系统服务。

## 3. 先在同一台机器上演示

### 第一步：生成新的 CA 和双方证书

在项目根目录运行一次：

```bash
python3 scripts/generate_certs.py
```

生成内容如下。为方便阅读，这里列出路径；所有私钥均由本机 OpenSSL 随机生成，交付压缩包没有预置私钥。

| 路径 | 内容及用途 |
| --- | --- |
| `certs/authority-private/ca.key` | 根 CA 私钥，只由证书管理员离线保管，不分发给聊天端 |
| `certs/ca.crt` | 根 CA 公开证书 |
| `certs/alice/` | Alice 自己的证书、私钥、CA 证书，以及 Bob 的公开证书 |
| `certs/bob/` | Bob 自己的证书、私钥、CA 证书，以及 Alice 的公开证书 |

若目录已经存在，脚本会拒绝覆盖。不要每次聊天重新生成证书。

### 第二步：终端 A 启动 Alice

```bash
cd securechat-openssl
bash scripts/alice.sh
```

首次启动会要求设置本地记录口令，并输入两次。至少 12 个字符，可包含中文；建议使用较长的随机口令。输入口令时终端不显示字符，这是正常行为。

看到下列提示后保持终端开启：

```text
正在监听 ('127.0.0.1', 8443)，等待指定对端……
```

### 第三步：终端 B 启动 Bob

另开一个终端，进入同一项目目录：

```bash
cd securechat-openssl
bash scripts/bob.sh
```

Bob 设置自己的本地记录口令。两边的口令可不同；该口令只用于本地记录，不通过网络交换，也不是证书私钥口令。

连接成功后双方均显示：

```text
双向认证通过 | TLSv1.3 | <实际协商的加密套件>
对端证书 SHA-256: <实际指纹>
输入消息后回车发送；/help 查看帮助；/quit 退出。
我>
```

两边都可以输入中文或英文消息并按回车发送。输入 `/quit` 结束，输入 `/help` 查看帮助。接收到消息后会显示 `[对方]`。单条消息最多 16384 个 UTF-8 字节。终端接收消息时会重新显示输入提示，正在编辑的文字可能受显示刷新影响。

### 第四步：输入口令查看历史

先退出聊天，再分别查看：

```bash
bash scripts/history.sh alice
bash scripts/history.sh bob
```

默认显示最近 50 条消息，查看全部消息：

```bash
bash scripts/history.sh alice --limit 0
```

查看完整的会话事件、证书指纹和消息确认事件：

```bash
bash scripts/history.sh alice --json
```

正确口令通过解密与完整性校验后才显示内容；错误口令返回错误并退出，不显示聊天明文。数据库自身也没有保存口令。忘记口令无法恢复原记录。

历史时间使用 UTC，例如 `2026-12-14T08:00:00.000+00:00`。发出的消息显示“对端已保存”或“未确认”。“对端已保存”表示程序收到了对端在完成本地加密保存后发出的 ACK；不表示对方的人已经阅读。突然断网可能造成对端已经保存而本端没有收到确认，此时本端保守显示“未确认”。

### 第五步：以后继续聊天

重复运行 Alice 与 Bob 启动脚本即可。原历史文件存在时输入原口令，新的消息会追加保存。每次监听只接受一个指定对端的聊天会话，会话结束后退出；再次聊天需要重新启动。

## 4. 在两台 Linux 机器上运行

示例：Alice 为 `192.168.56.101`，Bob 为 `192.168.56.102`。替换为你实际的地址；VMware 可以使用同一 NAT 网络、桥接网络或主机专用网络，前提是两台机器能直接互通。

### 4.1 两边安装项目和依赖

两台机器都解压同一份项目，并执行 `bash scripts/setup.sh`。

### 4.2 只在可信的证书管理机器生成一次证书

```bash
python3 scripts/generate_certs.py \
  --server-name alice.chat \
  --server-ip 192.168.56.101
```

如果此前已经生成过 `certs`，可以直接使用它并在连接时设置 `--server-name alice.chat`，因为默认证书也包含 `alice.chat`。如果确实需要一套独立证书，请使用 `--out new-certs`，不要覆盖仍在使用的证书。

证书分发：

- Alice 只接收完整的 `certs/alice/` 目录。
- Bob 只接收完整的 `certs/bob/` 目录。
- 根 CA 私钥目录 `authority-private` 留在证书管理机器，不复制给双方。
- 对端公开证书与 CA 证书应经可信渠道分发；两边可线下核对下述指纹。

例如，若在 Alice 机器生成证书，可以通过已核实身份的 SSH/SCP 将 Bob 目录分发给 Bob。不要将包含双方私钥的整个 `certs` 目录传给任一其他参与者。

```bash
# 在Alice/证书管理机器执行，替换账号和Bob项目路径
scp -r certs/bob bobuser@192.168.56.102:~/securechat-openssl/certs/
```

上面的目标 `~/securechat-openssl/certs/` 需先在 Bob 机器创建：

```bash
mkdir -p certs
chmod 700 certs
```

复制后分别确认本端私钥权限：

```bash
# Alice机器
chmod 600 certs/alice/alice.key
# Bob机器
chmod 600 certs/bob/bob.key
```

核对双方公开证书指纹：

```bash
# Alice查看自己要连接/接受的Bob证书
.venv/bin/python -m securechat fingerprint certs/alice/bob.crt
# Bob查看自己要连接的Alice证书
.venv/bin/python -m securechat fingerprint certs/bob/alice.crt
```

应与证书管理员或证书持有者通过另一可信渠道提供的同一证书指纹一致。公开证书不含私钥。

### 4.3 Alice 监听

```bash
bash scripts/alice.sh --host 0.0.0.0 --port 8443
```

默认脚本只监听本机回环地址；跨机器时必须指定可达接口或 `0.0.0.0`。只在已经启用 UFW 且规则阻止连接时，可按实际 Bob 地址开放端口：

```bash
sudo ufw allow from 192.168.56.102 to any port 8443 proto tcp
```

### 4.4 Bob 连接

```bash
bash scripts/bob.sh \
  --host 192.168.56.101 \
  --port 8443 \
  --server-name alice.chat
```

`--host` 是用于建立 TCP 连接的实际地址；`--server-name` 是用于验证服务端证书 SAN 的预期身份名称。这里 `alice.chat` 不需要被 DNS 解析，TCP 仍连接 `--host` 指定的地址。

通信路径为 Bob → Alice 的直连 TCP/TLS。跨越不提供入站映射的 NAT 时，需要自行配置可达地址或端口映射；本项目不包含 NAT 穿透服务。

## 5. 完整命令，不使用快捷脚本

以下命令在项目根目录执行。

监听端：

```bash
.venv/bin/python -m securechat listen \
  --host 127.0.0.1 --port 8443 \
  --ca certs/alice/ca.crt \
  --cert certs/alice/alice.crt \
  --key certs/alice/alice.key \
  --peer-cert certs/alice/bob.crt \
  --history history/alice.db
```

连接端：

```bash
.venv/bin/python -m securechat connect \
  --host 127.0.0.1 --port 8443 --server-name alice.chat \
  --ca certs/bob/ca.crt \
  --cert certs/bob/bob.crt \
  --key certs/bob/bob.key \
  --peer-cert certs/bob/alice.crt \
  --history history/bob.db
```

查看记录：

```bash
.venv/bin/python -m securechat history --history history/alice.db --limit 0
```

如果要让 Bob 监听，只需交换角色，使用 Bob 本端证书和 Alice 的公开证书启动 `listen`；Alice 使用自己的证书启动 `connect --server-name bob.chat`。生成的两端证书都具有 `serverAuth` 和 `clientAuth` 用途。

## 6. 私钥与本地记录

| 项目 | 说明 |
| --- | --- |
| TLS 私钥 | `certs/alice/alice.key` 或 `certs/bob/bob.key`，标识聊天端身份 |
| 本地历史文件 | `history/alice.db`、`history/bob.db`，其中消息正文和事件元数据均加密 |
| 历史口令 | 每端自行设置，通过交互终端输入；不写入文件，不出现在命令参数中，不发给对端 |
| 历史派生算法 | scrypt，`N=32768, r=8, p=1`，16字节随机盐，32字节输出 |
| 历史加密算法 | AES-256-GCM，每次加密使用新生成的12字节随机nonce与128位认证标签 |
| 完整性 | 每条记录认证自身序号、上一条密文哈希及文件标识；加密状态认证总记录数和链尾 |
| 本地权限 | 新文件为600，新目录为700；运行时拒绝组/其他用户可读的TLS私钥 |

默认生成的演示私钥没有额外 PEM 口令，依靠本机文件权限保护。如需要加密保存 TLS 私钥，可以使用 OpenSSL 转为加密 PEM，再通过 `--key-password` 交互输入私钥口令：

```bash
umask 077
openssl pkey -in certs/alice/alice.key -aes-256-cbc -out certs/alice/alice-encrypted.key

.venv/bin/python -m securechat listen \
  --ca certs/alice/ca.crt --cert certs/alice/alice.crt \
  --key certs/alice/alice-encrypted.key --key-password \
  --peer-cert certs/alice/bob.crt --history history/alice.db
```

转换命令保留原始未加密私钥；如需要只保留加密副本，应自行完成备份与密钥文件管理。`--key-password` 与本地历史口令是两项独立凭据。

## 7. 自动测试与验收

```bash
bash scripts/test.sh
```

测试使用临时 CA、临时证书与临时数据库，不会使用或修改你的正式证书及历史。包含实际 TCP/TLS 连接和真实伪终端 CLI 交互，并非仅模拟函数返回值。

已执行测试的结果与环境见 `docs/TEST_RESULTS.md`，原始输出见 `docs/test-output.txt`。详细实现见 `docs/DESIGN.md`，手工测试步骤见 `docs/ACCEPTANCE.md`。

## 8. 文件分工

| 文件 | 职责 |
| --- | --- |
| `securechat/__main__.py` | 命令参数、口令输入、历史展示与入口 |
| `securechat/tls.py` | OpenSSL TLS配置、双向认证和指定对端证书校验 |
| `securechat/protocol.py` | 长度前缀消息分帧和输入限制 |
| `securechat/chat.py` | 异步双向通信、消息确认、终端处理和加密记录采集 |
| `securechat/vault.py` | scrypt、AES-GCM、密文链、SQLite事务与文件锁 |
| `scripts/generate_certs.py` | 调用OpenSSL创建CA及双方证书 |
| `scripts/setup.sh` | 创建虚拟环境并安装依赖 |
| `scripts/alice.sh` / `scripts/bob.sh` | 快速启动本地演示或两机聊天 |
| `scripts/history.sh` | 输入本端口令查看历史 |
| `tests/test_security.py` | TLS、协议、加密存储测试 |
| `tests/test_cli.py` | 两个真实终端进程的完整交互测试 |

## 9. 常见问题

**连接被拒绝**：先启动监听端，确认端口一致。跨机器时监听端需使用 `--host 0.0.0.0`，并检查实际IP、VMware网络模式及防火墙。

**证书验证失败**：检查机器时间、CA证书、证书有效期以及 `--server-name`。不要关闭证书验证来绕过问题。

**对端证书与指定证书不一致**：检查 `--peer-cert` 是否确实指向当前对端的公开证书。重新签发证书后也必须经可信渠道更新对端保存的公开证书。

**私钥权限过宽**：执行 `chmod 600 <本端私钥路径>`。不要以 `sudo` 运行整个聊天应用来解决权限问题。

**口令错误，或文件已损坏/被篡改**：系统无法区分这两种认证失败。确认输入的是对应历史文件的原口令；系统不会自动重建或覆盖无法解密的记录。

**该记录正在被另一个进程使用**：先退出使用该历史文件的聊天/查看进程。本版按文件实施互斥，避免并发写入破坏密文链。

**在聊天程序运行后没有其他输入窗口**：这就是终端聊天程序，认证成功后直接在当前终端输入并回车即可。监听端在对端连接前只等待连接。

## 10. 适用范围

该版本实现课程要求和可运行演示，未进行独立安全审计。它保护网络传输和静态历史记录，但登录后的终端、程序内存和被完全控制的主机仍可能暴露消息。历史加密不能阻止离线猜测弱口令；整份数据库被替换成旧的合法备份时，没有外部可信锚点可用于发现整体回滚。本版未实现证书撤销服务、证书自动续期、历史口令修改、断线重连与消息自动重传。

## 11. 主要技术依据

- Python `ssl` 官方文档（说明底层使用OpenSSL）：https://docs.python.org/3/library/ssl.html
- OpenSSL `req`：https://docs.openssl.org/3.0/man1/openssl-req/
- OpenSSL `x509`：https://docs.openssl.org/3.0/man1/openssl-x509/
- cryptography AEAD / AESGCM：https://cryptography.io/en/latest/hazmat/primitives/aead/
- cryptography scrypt：https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/
