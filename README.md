# privateGeodata

零依赖（仅 Python 标准库）自动构建 V2Ray Protobuf 规范的 `geosite.dat` 与 `geoip.dat`（附带 `.sha256sum` 校验文件），供 `honk`、`dae`、`mihomo`、`v2ray/xray` 直接订阅与自动更新。

> 本仓库仅收录**公开上游规则源与公共自定义规则集**，不包含任何节点、订阅 Token 或私密内网域名。

## 直链地址

### 1. `release` 分支直链（推荐用于 `honk` / `honk-android`，HTTP 200 无 302 重定向）

- `geosite.dat`: `https://raw.githubusercontent.com/Simonskiii/privateGeodata/release/geosite.dat`
- `geosite.dat.sha256sum`: `https://raw.githubusercontent.com/Simonskiii/privateGeodata/release/geosite.dat.sha256sum`
- `geoip.dat`: `https://raw.githubusercontent.com/Simonskiii/privateGeodata/release/geoip.dat`
- `geoip.dat.sha256sum`: `https://raw.githubusercontent.com/Simonskiii/privateGeodata/release/geoip.dat.sha256sum`

### 2. GitHub Release 附件链接

- `geosite.dat`: `https://github.com/Simonskiii/privateGeodata/releases/latest/download/geosite.dat`
- `geosite.dat.sha256sum`: `https://github.com/Simonskiii/privateGeodata/releases/latest/download/geosite.dat.sha256sum`
- `geoip.dat`: `https://github.com/Simonskiii/privateGeodata/releases/latest/download/geoip.dat`
- `geoip.dat.sha256sum`: `https://github.com/Simonskiii/privateGeodata/releases/latest/download/geoip.dat.sha256sum`

## `honk` 配置示例

```dae
assets {
    geodata {
        geosite: 'https://raw.githubusercontent.com/Simonskiii/privateGeodata/release/geosite.dat'
        geoip:   'https://raw.githubusercontent.com/Simonskiii/privateGeodata/release/geoip.dat'
        route: Proxy
        auto_update: true
        cron: '20 4 * * *'
        checksum: true
    }
}
```

## 本地验证与构建

```bash
python3 -m unittest -v
python3 build_geodata.py --manifest manifest.json --output-dir dist
```
