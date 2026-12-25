# 项目常量命名

本仓库的常量按 `MINIOS_模块名_特性名_功能名_用途` 全大写命名，覆盖全局的常量命名约定。
例如 `MINIOS_MM_PAGE_SIZE_BYTES`。复合词可用下划线分隔。每条声明只定义一个常量。
适用范围与示例见 [工程约定](docs/engineering.md#常量怎么命名)。修改后运行 `make check-constants` 和 `make test-all`。
