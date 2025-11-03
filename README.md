# 7zdec Tool

**7zdec** is a simple Python program for analyzing 7zip-format compressed files.  
It presents the internal structure of the archive in an intuitive way.  

7zdec supports multiple compression algorithms (**LZMA2**, **LZMA**, **PPMd**, **BZip2**) and encryption formats,  
but it does **not** support non-7z formats (such as **tar**, **wim**, or **zip**).  

For details on the 7zip format, refer to the documentation **7zFormat.txt**,  
which can be obtained by downloading the source code from [7-zip](https://www.7-zip.org/download.html).

---

## Running

My runtime environment is **Python 3.13.7**, but I haven’t tested compatibility with other versions,  
so I can’t provide a definitive list of supported Python versions.

### Command-line usage

```bash
python 7zdec.py [-h or --help] [-p or --password <password>] <7zfile path>

To run 7zdec
    pip install pycryptodome
    pip install pyppmd
    pip install pendulum

The program’s output is printed to the terminal.
To keep the alignment tidy, you must use a monospaced font (e.g., Source Code Pro).
For cleaner output, hexadecimal numbers are shown without prefixes like 0x.
Some quantity fields are displayed in decimal, following normal human-reading conventions.
To distinguish between decimal and hexadecimal values, different character sets are used: standard ASCII digits for decimal, and special digits (U+1D7CE and following) for hexadecimal.

If your terminal font doesn’t support these Unicode characters and you see  , you can set USE_GROUP = 0 in the code.
To change the visual style of the digits, set USE_GROUP to a value from 1 to 5, corresponding to Bold, Double-Struck, Sans-Serif, Sans-Serif Bold, and Monospace styles.
The character tables for these styles are defined in DEC_CHARS.

If your terminal supports colored text, you can modify the dec() function — uncomment the last line and adjust the ESC sequences — to display decimal numbers in color.

An example of parsing output is shown below.

# 7zdec

7zdec 是一个简单的对7zip格式压缩文件进行分析的 Python 程序，以直观的方式展现压缩文件内部结构。
7zdec 支持不同的压缩算法（LZMA2、LZMA、PPMd、BZip2）和加密格式，但不支持非7z格式（tar、wim、zip）。
7zip 格式参考文档 7zFormat.txt，可以从 [7-zip](https://www.7-zip.org/download.html) 下载源代码后获得。

## 运行
我的运行环境是 Python 3.13.7，但我没有验证版本兼容性，所以无法给出一个支持本程序运行的版本清单。
命令行参数为：

    python 7zdec.py [-h or --help] [-p or --password <password>] <7zfile path>

对于加密压缩格式，需要提供 password 才能解析。

运行 7zdec 需要安装一些库，包括：

    pip install pycryptodome
    pip install pyppmd
    pip install pendulum


运行的输出显示在终端上。为了显示整齐不错位，必须使用等宽字体，比如 `Source Code Pro` 等。
为了显示简洁，默认显示 16 进制数值，没有在数值开头增加 `'0x'` 等标示。
还有部分标示数量等内容的显示内容按照人类阅读习惯用 10 进制标示。
为了区分 10 进制数值和 16 进制数值，在字符上做了区分，用普通ASCII编码表示 16 进制，用 U+1D7CE 编码开始的一些特殊 0~9 字形表示 16 进制。
如果终端字体不支持，出现了 ` ` 可以将代码中 `USE_GROUP` 改为 `0`。如果想改变字形风格，可以将 `USE_GROUP` 改为 `1` 到 `5` 之间的数字，
分别是 Bold、DoubleStruck、Sans-serif、Sans-serif bold、Monospace 字形。字形的字符表在 `DEC_CHARS` 中定义。
如果终端支持彩色字体，可以修改 `dec()` 函数，取消最后一行注释并修改 ESC 序列，用彩色数字标示 10 进制。

## 一个加密压缩文件的解析输出示例

```
python 7zdec.py -p 12345678 7zformat.7z 
         𝟐𝟐𝟏𝟎    7zformat.7z [00000000:000008A1]
00000000:  𝟑𝟐    ├─ SignatureHeader [00000000:0000001F]                     | 37 7A BC AF 27 1C 00 04 41 BA 54 D7 00 08 00...
00000000:   𝟔    │  ├─ Magic = '7z'BCAF271C                                 | 37 7A BC AF 27 1C
00000006:   𝟐    │  ├─ Version = 𝟎.𝟒                                        | 00 04
00000008:   𝟒    │  ├─ StartHeaderCRC = D754BA41                            | 41 BA 54 D7
0000000C:   𝟖    │  ├─ NextHeaderOffset = 00000800                          | 00 08 00 00 00 00 00 00
00000014:   𝟖    │  ├─ NextHeaderSize = 00000082                            | 82 00 00 00 00 00 00 00
0000001C:   𝟒    │  └─ NextHeaderCRC = B996BD91                             | 91 BD 96 B9
00000820: 𝟏𝟑𝟎    ├─ Header [00000820:000008A1]                              | 01 04 06 00 01 09 88 00 00 07 0B 01 00 02 24...
00000820:   𝟏    │  ├─ ID: kHeader = 01                                     | 01
00000821:   𝟏    │  │  ├─ ID: kMainStreamsInfo = 04                         | 04
00000822:   𝟏    │  │  │  ├─ ID: kPackInfo = 06                             | 06
00000823:   𝟏    │  │  │  │  ├─ PackPos = 00000000                          | 00
00000824:   𝟏    │  │  │  │  ├─ NumPackStreams = 𝟏                          | 01
00000825:   𝟏    │  │  │  │  ├─ ID: kSize = 09                              | 09
00000826:   𝟐    │  │  │  │  │  └─ PackSizes = [800]                        | 88 00
00000828:   𝟏    │  │  │  │  └─ ID: kEnd = 00                               | 00
00000829:   𝟏    │  │  │  ├─ ID: kUnpackInfo = 07                           | 07
0000082A:   𝟏    │  │  │  │  ├─ ID: kFolder = 0B                            | 0B
0000082B:   𝟏    │  │  │  │  │  ├─ NumFolders = 𝟏                           | 01
0000082C:   𝟏    │  │  │  │  │  ├─ External = 0 (Folders[NumFolders])       | 00
0000082D:   𝟏    │  │  │  │  │  ├─ [𝟎]NumCoders = 𝟐                         | 02
0000082E:   𝟏    │  │  │  │  │  │  ├─ [𝟎][𝟎]CodecIdSize=𝟒,IsComplexCoder=False,ThereAreAttributes=True | 24
0000082F:   𝟒    │  │  │  │  │  │  ├─ [𝟎][𝟎]CodecId = 7zAES                 | 06 F1 07 01
00000833:   𝟏    │  │  │  │  │  │  ├─ PropertiesSize[𝟎][𝟎] = 𝟏𝟖             | 12
00000834:  𝟏𝟖    │  │  │  │  │  │  ├─ Properties[𝟎][𝟎] = UmCyclesPower=19, salt=None, IV=0332F4A10288A994CA0C3F98795FA765 | 53 0F 03 32 F4 A1 02 88 A9 94 CA 0C 3F 98 79...
00000846:   𝟏    │  │  │  │  │  │  ├─ [𝟎][𝟏]CodecIdSize=𝟑,IsComplexCoder=False,ThereAreAttributes=True | 23
00000847:   𝟑    │  │  │  │  │  │  ├─ [𝟎][𝟏]CodecId = LZMA                  | 03 01 01
0000084A:   𝟏    │  │  │  │  │  │  ├─ PropertiesSize[𝟎][𝟏] = 𝟓              | 05
0000084B:   𝟓    │  │  │  │  │  │  └─ Properties[𝟎][𝟏] = lc=3,lp=0,pb=2,dictSize=𝟖𝟏𝟗𝟐 | 5D 00 20 00 00
00000850:   𝟏    │  │  │  │  │  ├─ InIndex[𝟎] = 00000001                    | 01
00000851:   𝟏    │  │  │  │  │  └─ OutIndex[𝟎] = 00000000                   | 00
00000851:   𝟏    │  │  │  │  └─ ID: kEnd = 00                               | 00
00000852:   𝟏    │  │  │  ├─ ID: kCodersUnpackSize = 0C                     | 0C
00000853:   𝟒    │  │  │  │  └─ UnPackSize = [7F5,1D9B]                     | 87 F5 9D 9B
00000857:   𝟏    │  │  │  └─ ID: kEnd = 00                                  | 00
00000858:   𝟏    │  │  ├─ ID: kSubStreamsInfo = 08                          | 08
00000859:   𝟏    │  │  │  ├─ ID: kCRC = 0A                                  | 0A
0000085A:   𝟏    │  │  │  │  ├─ AllAreDefined = 01                          | 01
0000085B:   𝟖    │  │  │  │  └─ CRCs = [E5A5AD91]                           | 91 AD A5 E5 00 00 05 01
0000085F:   𝟏    │  │  │  └─ ID: kEnd = 00                                  | 00
00000860:   𝟏    │  │  └─ ID: kEnd = 00                                     | 00
00000861:   𝟏    │  ├─ ID: kFilesInfo = 05                                  | 05
00000862:   𝟏    │  │  ├─ NumFiles = 𝟏                                      | 01
00000863:   𝟏    │  │  ├─ ID: kDummy (v0.4) = 19                            | 19
00000864:   𝟖    │  │  │  └─ Dummy[8] = [08,00,00,00,00,00,00,00]           | 08 00 00 00 00 00 00 00
0000086D:   𝟏    │  │  ├─ ID: kName = 11                                    | 11
0000086E:   𝟏    │  │  │  ├─ External = 𝟐𝟕                                  | 1B
0000086F:   𝟏    │  │  │  ├─ DataIndex = 0000001B                           | 00
00000870:  𝟐𝟔    │  │  │  └─ Name[0] = 7zFormat.txt (F)                     | 37 00 7A 00 46 00 6F 00 72 00 6D 00 61 00 74...
0000088A:   𝟏    │  │  ├─ ID: kDummy (v0.4) = 19                            | 19
0000088B:   𝟎    │  │  │  └─ Dummy[0] = []
0000088C:   𝟏    │  │  ├─ ID: kMTime = 14                                   | 14
0000088D:   𝟏    │  │  │  ├─ AllAreDefined = 0A                             | 0A
0000088E:   𝟏    │  │  │  ├─ External = 01                                  | 01
0000088F:   𝟏    │  │  │  ├─ DataIndex = 00000001                           | 00
00000890:   𝟖    │  │  │  └─ Time = 2018-05-12 13:15:22 CST                 | 78 B8 61 3A B0 E9 D3 01
00000898:   𝟏    │  │  ├─ ID: kWinAttributes = 15                           | 15
00000899:   𝟏    │  │  │  ├─ AllAreDefined = 06                             | 06
0000089A:   𝟏    │  │  │  ├─ External = 01                                  | 01
0000089B:   𝟏    │  │  │  ├─ DataIndex = 00000000                           | 00
0000089C:   𝟒    │  │  │  └─ Attributes = A(Archive)[00000020]              | 20 00 00 00
000008A0:   𝟏    │  │  └─ ID: kEnd = 00                                     | 00
000008A1:   𝟏    │  └─ ID: kEnd = 00                                        | 00
00000020:𝟐𝟎𝟒𝟖    └─ PACKED[0] [00000020:0000081F]                           | 81 27 24 11 B8 9E DA C1 13 67 22 49 51 B0 59...
00000000:𝟐𝟎𝟒𝟖       └─ decode[7zAES] [00000000:000007FF]                    | 00 1B 9E 80 04 65 96 5E 6B 5C 77 CD 9D CA 67...
00000000:𝟕𝟓𝟗𝟑          └─ decode[LZMA] [00000000:00001DA8]                  | 37 7A 20 46 6F 72 6D 61 74 20 64 65 73 63 72...
00000000:𝟕𝟓𝟗𝟑             └─ 7zFormat.txt                                   | 37 7A 20 46 6F 72 6D 61 74 20 64 65 73 63 72...
```



