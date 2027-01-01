# privateGeodata

零依赖（仅 Python 标准库）自动构建 V2Ray Protobuf 规范的 `geosite.dat` 与 `geoip.dat`（附带 `.sha256sum` 校验文件），供 `honk`、`dae`、`mihomo`、`v2ray/xray` 直接订阅与自动更新。

> 本仓库仅收录**公开上游规则源与公共自定义规则集**，不包含任何节点、订阅 Token 或私密内网域名。

## Release 产物直链

- `geosite.dat`: `https://github.com/Simonskiii/privateGeodata/releases/latest/download/geosite.dat`
- `geosite.dat.sha256sum`: `https://github.com/Simonskiii/privateGeodata/releases/latest/download/geosite.dat.sha256sum`
- `geoip.dat`: `https://github.com/Simonskiii/privateGeodata/releases/latest/download/geoip.dat`
- `geoip.dat.sha256sum`: `https://github.com/Simonskiii/privateGeodata/releases/latest/download/geoip.dat.sha256sum`

## `honk` 配置示例

```dae
assets {
    geodata {
        geosite: 'https://github.com/Simonskiii/privateGeodata/releases/latest/download/geosite.dat'
        geoip:   'https://github.com/Simonskiii/privateGeodata/releases/latest/download/geoip.dat'
        route: Proxy
        auto_update: true
        cron: '0 5 * * *'
        checksum: true
    }
}
```

## 本地验证与构建

```bash
python3 -m unittest -v
python3 build_geodata.py --manifest manifest.json --output-dir dist
```
