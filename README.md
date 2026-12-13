# CarveTrace 2.0

CarveTrace 是一个数字取证课程项目。它按字节扫描原始镜像，根据文件内部结构提取连续存放的 JPEG 和 PNG。即使没有文件分配表、目录项或原始文件名，也可以获得恢复文件、原始字节位置和 SHA-256 校验值。

## 运行示例

在 Windows 11、64 位 Python 3.13.5 下测试。主程序、核验工具、回归测试和性能测试仅用标准库，需要 Python 3.11 或更高版本。在包含 `carvetrace.py` 的目录运行以下命令即可复现实验。

```console
python demo.py demo-run
python verify.py demo-run/evidence.raw demo-run/carved
python -m unittest -v
```

第一条命令会创建 `demo-run` 目录。再次运行时请指定新的目录名。实验生成 65,536 字节的合成镜像，包含 4 个完整文件和 4 个干扰或损坏样本。其中一张 JPEG 的注释含有形似文件末尾的字节，两张 PNG 在镜像中首尾相接。实验比较结构解析与“文件头之后取首个匹配文件尾”的简单方法。

| 实验输出 | 用途 |
| --- | --- |
| `demo-run/evidence.raw` | 本次生成的原始镜像 |
| `demo-run/ground_truth.json` | 生成时记录的对象标签、原始区间、长度及摘要 |
| `demo-run/carved/` | 恢复文件及扫描清单 `manifest.json` |
| `demo-run/evaluation.json` | 两种方法的精确率、召回率、错误数和完整性核对结果 |

在这组样本上，CarveTrace 能逐字节恢复 4 个完整文件。对照方法正确恢复 3 个，另输出 4 个错误区间。评分要求格式、起点、终点和 SHA-256 全部匹配。召回率的分母为 4 个连续且完整的文件。

## 扫描自己的镜像副本

```console
python carvetrace.py evidence.raw case-output
python verify.py evidence.raw case-output
python carvetrace.py --help
```

将 `evidence.raw` 替换为已有的普通镜像文件路径，`case-output` 替换为尚不存在的输出目录。单个候选默认最多检查 64 MiB，遇到更大的图片可添加 `--max-mib 256` 等参数。镜像应在整个分析期间保持稳定。程序以只读方式打开镜像，在提取前后计算全镜像 SHA-256，并在两次摘要和镜像大小一致后写入最终清单。中断后如目录中缺少 `manifest.json`，请另选新目录重新分析。

清单的 `evidence` 记录镜像名称、字节数和 SHA-256。`recovered` 中每条记录含格式、像素尺寸、编码方式、输出文件名、长度、摘要和原始范围 `[start, end_exclusive)`，从镜像第 0 字节开始计数。`rejected` 记录未通过校验的候选起点及原因。例如，`PNG CRC mismatch in IDAT` 表示该候选中的图像数据块内容与其存储的校验值不一致。

独立命令 `verify.py` 也可读取 1.0 的清单。它核验镜像摘要、文件名、区间、头尾、长度、恢复件摘要，并逐字节比对源区间。若检查失败，它会说明原因并返回非零退出码。核验通过说明列出的恢复件与输入相符。核验器无法证明输入来源、找出全部遗漏或认证清单中的分类标签。

## 比对已知文件

在 UTF-8 文本 `known.txt` 中每行放一个 64 位十六进制 SHA-256。可留空行，用 `#` 开头的整行写注释。用下列命令即可在恢复时标记命中项。

```console
python carvetrace.py evidence.raw case-output-known --known-hashes known.txt
```

清单会记录所用列表的文件名、SHA-256 和不同摘要的个数。每个命中项的 `known_match` 为真。相同内容再次出现时，`duplicate_of` 指向首次导出的文件名。所有副本均保留各自的镜像偏移。

## 复现实测

下列命令各生成一份新的 JSON。重跑时另选文件名。第二条命令使用 Pillow 生成和解码图像，报告中的实验使用 Pillow 11.2.1。

```console
python benchmark.py benchmark-v2.json
python evaluate.py corpus.json
```

- `benchmark.py` 分别生成 16、64、256 MiB 镜像。每个 4 MiB 区间的开头放置演示样本，其余字节填入 0x55。每种规模预热一次，另启动五个独立进程正式计时。测量范围为 `carve()`，含两次源摘要、扫描、导出和清单写入。进程启动、造样和独立核验位于计时范围外。保留系统缓存，吞吐率为镜像 MiB 除以秒数。Windows 使用峰值工作集计量，包括驻留的映射页。原始试次在 `cases[].runs`，汇总在 `cases[].summary`。每一次都核对输出和真值，使用完毕后自动清理临时镜像。
- `evaluate.py` 用固定随机种子生成 48 个 JPEG、48 个 PNG，再增加 4 份副本及 20 个异常 PNG。脚本会比较原始区间和摘要、调用独立核验器、用 Pillow 解码，并检查已知文件和重复项标记。标签及摘要保存在 JSON 的 `truth` 中。
- 要对照 1.0，可用实验数据包中 `v1/carvetrace.py`，也可从 Git 提交 `ac28b60` 提取同一文件。将其路径作为 `python benchmark.py benchmark-v1.json --engine PATH` 和 `python evaluate.py comparison.json --reference PATH` 中的 PATH。仅指定可信的本地 Python 源文件。

## 方法与适用范围

- **PNG** 校验文件签名、块边界、关键块次序、图像头参数和各块 CRC，按顺序解压 IDAT，核对扫描行长度、滤波类型、流结束标记和 Adam7 各遍布局。带滤波字节的预期解压数据上限为 256 MiB。严格拒绝压缩流尾部的额外字节，可能过滤某些阅读器可显示的文件。
- **JPEG** 处理采用 Huffman 编码的顺序或渐进 DCT 图像。解析器按段长度跳过注释和应用数据，核对帧、编码表和扫描头，在扫描数据中处理字节填充及重启标记，再定位 EOI。
- **解释结果** 结构校验通过表示获得了一段符合所检查规则的候选字节。判断像素能否正确解码还需使用独立解码器。原文件名、拍摄时间和删除状态需结合文件系统或其他证据确定。
- **碎片与嵌套** 仅提取连续区间。无头碎片、缺少中间数据或分散在多个区间的文件需要其他恢复方法。一个候选通过后会跳至其末尾，因此嵌在完整文件内部的缩略图不会单独导出。
- **资源使用** 每轮搜索 4 MiB 范围内的起点，按候选上限向后映射，以处理跨窗口的文件。全镜像哈希采用分块读取。结果清单与重复项索引随候选数量增长。
