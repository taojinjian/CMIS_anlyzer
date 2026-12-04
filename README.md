# CMIS 写码文件解析工具 (cmis_analyzer)

解析 / 校验 / 编辑 CMIS 光模块写码文件（QSFP-DD 等 CMIS 管理的模块）。
依据规范：**OIF-CMIS-05.3**（内存映射）与 **SFF-8024 Rev 4.13**（枚举码表）。
纯 Python 标准库实现，无第三方依赖；Python 3.9+。

## 文件格式

- **256 字节**：Lower Memory（字节 0–127）+ Upper Page 00h（字节 128–255），
  即常见的写码镜像布局（`bin/30808000001.bin` 即此格式）。
- **更大的文件**：需要 manifest 指明每个 128 字节页的位置（`--manifest`，
  或自动识别 `<文件名>.manifest.json` / `<文件名>.json` 边车文件）：

```json
{"format": "cmis_pages",
 "pages": [
   {"page": null, "offset": 0},
   {"page": 0,    "offset": 128},
   {"page": 1,    "offset": 256},
   {"page": 16, "bank": 0, "offset": 384}
 ]}
```

## 图形界面（tkinter 桌面窗口）

```bash
python -m cmis_analyzer gui            # 或不带子命令直接: python -m cmis_analyzer
python -m cmis_analyzer gui file.bin    # 启动并打开指定文件
```

也可**双击项目根目录的 `cmis_analyzer_gui.pyw`**（无控制台窗口）启动。

界面布局：

```
┌──────────────────────────────────────────────────────────────────┐
│ [打开] [保存] [另存为] [编辑字段] [原始字节] [重新校验]   路径 →  │
├───────────────────────────────┬──────────────────────────────────┤
│ 页 / 字段      地址  值  单位  │ 字段详情                          │
│ ▼ lower_memory                │   字段    VendorSN                │
│   Identifier    0    QSFP+...  │   所在页  page_00h                │
│   Temperature  14   21.57 degC│   地址    166 (0xA6)              │
│ ▼ page_00h                    │   原始字节 4A544132...             │
│   VendorName  129   JTPTICS    │   解码值  JTA202510004            │
│   VendorOUI   145   00-00-00 ⚠│   [编辑值]  [编辑原始字节]         │
├───────────────────────────────┴──────────────────────────────────┤
│ [校验结果|Hex 视图]  错误红/警告黄着色;  16 字节 hex+ASCII 对照     │
├──────────────────────────────────────────────────────────────────┤
│ 状态栏: 文件名(已修改)  |  0 错误 / 1 警告  |  256 字节             │
└──────────────────────────────────────────────────────────────────┘
```

- **双击字段**（或回车 / 编辑按钮）→ 按字段类型弹出合适的编辑器：
  - 枚举字段：下拉列出全部规范定义码（如 Identifier、ConnectorType），也可手输名称或 `0x` 码值
  - 应用描述符 / 复合位段：JSON 编辑器（预填当前解码值）
  - ASCII / 数值 / 日期码：单行输入，带单位与格式提示
  - 任何字段都可经 **原始字节** 通道直接改 hex
- 每次编辑即时走 CLI 同一套编码管线（往返校验拒绝非法值），并**自动重算页校验和**；
  校验结果面板与字段树的红/黄着色实时刷新
- **保存**到原路径时自动备份 `<名称>.bin.bak`；标题栏 `*` 标记未保存修改；
  关闭窗口前未保存会询问

## 命令

```bash
# 解析为 JSON（字段名 / 地址 / 原始字节 / 解码值 / 校验状态）
python -m cmis_analyzer parse  bin/30808000001.bin -o report.json

# 校验：退出码 0=通过  1=有警告  2=有错误
python -m cmis_analyzer verify bin/30808000001.bin

# 编辑字段并重算校验和（枚举可用码值或名称，数值接受小数）
python -m cmis_analyzer edit   bin/30808000001.bin \
    --set VendorSN=JTA202510005 \
    --set CableAssemblyLinkLength=7 \
    --set ConnectorType="No separable connector" \
    -o new.bin
python -m cmis_analyzer edit   file.bin --patch edits.json --in-place

# 注释式 hex dump
python -m cmis_analyzer dump   bin/30808000001.bin
```

`edit` 的 patch 文件格式：

```json
{"sets": [{"name": "VendorSN", "value": "JTA202510005"},
           {"name": "Temperature", "value": 22.5},
           {"name": "AppDescriptors", "value": [
             {"host_electrical_id": "0x50", "media_interface_id": 3,
              "host_lane_count": 4, "media_lane_count": 4,
              "host_lane_assignment_options": 1}]}],
 "raw":  [{"page": 0, "address": 200, "hex": "E0"}]}
```

写入规则：编辑后自动重算所有页的校验和（Page 00h：`byte 222 = sum(128..221) mod 256`；
Page 01h：`byte 255 = sum(130..254) mod 256`，排除 inactive FW 字节）；
`--in-place` 会先备份为 `<name>.bin.bak`；`--fail-on-error` 在结果含错误时拒绝写出；
每个值都会经过编码→解码回读的往返校验（如 17 字符的 PN、不落在 0.25W 网格上的功率都会被拒绝）。

## 校验规则（verify）

1. 逐页校验和（error）
2. Identifier 副本一致性：byte 0 == byte 128（error）
3. 枚举合法性：未定义码（error）、保留/厂商自定义区间（warning）
4. CMIS 版本高于工具认知（warning）
5. ASCII 字段含非打印字节（warning）
6. 应用描述符：Host ID 合法性、lane 数 1–8、FFh 结束标记（error/warning）
7. 铜缆衰减字段 vs MediaType 一致性（warning）
8. DateCode YYMMDD 格式（含 DDMMYY 疑似误用检测）
9. VendorOUI 全零（warning）
10. 保留区非零（info）

## 架构（扩展新页 = 只加数据）

```
cmis_analyzer/
  model.py     FieldDef / ChecksumRule / PageDef / DecodedField / Finding
  memory.py    ModuleImage：文件 ↔ lower + 各页字节（manifest 多页布局）
  registry.py  PAGE_REGISTRY：声明式字段表（lower/page00/page01）
  codec.py     解码器注册表，decode/encode 严格互逆（枚举、比例数值、
               ASCII、应用描述符、OUI、日期码、位图…）
  validate.py  10 条校验规则
  report.py    JSON 报告组装
  edit.py      编辑流水线（编码 → 回读比对 → 校验和重算 → 原子写入）
  gui.py       tkinter 图形界面（桌面窗口）
  tables/      从规范 PDF 转录的码表（SFF-8024 T4-1..4-13、CMIS 内部枚举）
tests/         72 个单测（含 GUI 自动化）；样例 bin 为 golden vector
tools/         开发用 PDF 文本提取脚本（运行时不依赖）
```

新增一页（如 banked Page 10h）：在 `registry.py` 加一个 `PageDef`
（`FieldDef` 元组 + `ChecksumRule`），引擎零改动。
banked 页的 key 为 `(page, bank)`，如 `(0x10, 0)`。

## 测试

```bash
python -m unittest discover tests    # 72 tests
```

样例文件 golden 断言（`tests/test_sample_golden.py`）：QSFP-DD (0x1E)、CMIS 5.2、
厂商 JTPTICS、PN `JTQ112-400GAOC5`（400G AOC 5m）、SN `JTA202510004`、日期 251020、
8 个应用描述符（IB NDR/400GAUI-4-S/L/200GAUI 等）、温度 21.5703125°C、Vcc 3.1071V、
功率等级 8（8.0W）、长度 5m、连接器 0x23、Page 00h 校验和 0x92 验证通过。
