# tls_daemon

一个面向七牛对象存储自定义域名的 TLS 自动续签守护进程。

它的工作方式是：

1. 用 Let’s Encrypt 的 DNS-01 签发证书。
2. 进程通过阿里云 DNS API，直接在业务域名对应的 `_acme-challenge` 记录下写入和清理 TXT challenge。
3. 证书续签后，自动上传到七牛并切换到对应域名。

## 前置条件

- 业务域名本身托管在阿里云 DNS 中。
- 你有阿里云 DNS 的 AK/SK，并且能修改对应解析记录。
- 你有七牛 AK/SK，并且有管理该域名 HTTPS 配置的权限。

## 配置

参考 [config.example.yaml](/Users/felic/code/tls_deamon/config.example.yaml)。

关键字段：

- `acme.environment`: Let’s Encrypt 环境，支持 `staging` 和 `production`，默认 `staging`。
- `alidns.zone_name`: 阿里云 DNS 中实际托管的根域，例如 `example.com`。`jobs[].domains` 的 `_acme-challenge` 记录必须落在这个 zone 下面。
- `dashboard.listen_addr`: 可视化页面监听地址。默认是 `127.0.0.1:8080`。
- `jobs[].domains`: 证书包含的域名列表。
- `jobs[].qiniu_domain`: 要在七牛上切换证书的那个域名。

测试完成准备签正式证书时，把配置改成：

```yaml
acme:
  environment: production
```

## 运行

单次执行：

```bash
go run ./cmd/tls-daemon run-once -config config.yaml
```

强制本次重新申请证书：

```bash
go run ./cmd/tls-daemon run-once -config config.yaml -force-renew
```

守护运行：

```bash
go run ./cmd/tls-daemon serve -config config.yaml
```

如果要在守护进程启动后立刻强制重签一次，也可以：

```bash
go run ./cmd/tls-daemon serve -config config.yaml -force-renew
```

`-force-renew` 只影响启动后的下一次 reconciliation，不会让后续定时任务持续重复申请。

只启动可视化页面：

```bash
go run ./cmd/tls-daemon dashboard -config config.yaml
```

启动后可打开：

```text
http://127.0.0.1:8080/
```

如果要给面板加登录保护，可以在启动前设置环境变量：

```bash
export TLS_DAEMON_DASHBOARD_USERNAME=admin
export TLS_DAEMON_DASHBOARD_PASSWORD='change-this-password'
```

设置后，`/` 和 `/api/status` 都需要先登录；`/healthz` 仍保持免登录，方便探活。

## Docker

构建镜像：

```bash
docker build -t tls-daemon .
```

容器运行时建议挂载配置和状态目录：

```bash
docker run --rm \
  -p 8080:8080 \
  -v "$(pwd)/config.yaml:/app/config.yaml:ro" \
  -v "$(pwd)/state:/app/state" \
  tls-daemon
```

如果你要从宿主机或其他容器访问 Dashboard，请把配置中的监听地址改成：

```yaml
dashboard:
  listen_addr: "0.0.0.0:8080"
```

同时提供只读 JSON 接口：

```text
http://127.0.0.1:8080/api/status
```

## 七牛 API

当前实现使用的是：

- 上传证书：`POST https://fusion.qiniuapi.com/sslcert`
- 替换已启用 HTTPS 的域名证书：`PUT https://api.qiniu.com/domain/<domain>/httpsconf`
- 若域名尚未启用 HTTPS，则回退到：`PUT https://api.qiniu.com/domain/<domain>/sslize`

## 状态目录

`state_dir` 下会保存：

- ACME 账户私钥
- 每个 job 的证书和私钥
- 每次部署到七牛后的 `cert_id`、证书摘要和过期时间

## 注意

- 这个项目会直接写 `_acme-challenge.<业务域名>` TXT 记录，不再依赖 CNAME 委托。
- `alidns.zone_name` 需要覆盖你的业务域名。例如 `assets.example.com` 通常对应 `example.com`。
- 它不会替你创建七牛域名，也不会帮你改业务主记录，只做续签和证书切换。
- 现在不再要求本机监听 DNS `53`。续签验证通过阿里云 DNS API 完成。
- 默认使用 Let’s Encrypt `staging`，避免测试阶段撞正式签发限额；切到正式环境时把 `acme.environment` 改成 `production`。
- Dashboard 默认只监听 `127.0.0.1:8080`，如果你要对外访问，建议放到反向代理后面并加访问控制。
- 如果你要接其他 ACME 服务，也可以直接填 `acme.directory_url` 覆盖默认目录地址。
