# 验证范围

本文拥有 library workspace 的最低充分证明与测试选择边界；它不授权产品进程、部署或生产验收面。

## 证明层级

| 层 | 独有风险 | 典型 carrier |
|---|---|---|
| T1 | 类型、状态机、schema、组件不变量 | Cargo/rustc、类型、codegen、组件测试 |
| T2 | 真实 provider/transaction/transport seam | conformance、真实 DB/broker/identity integration |

- 约束强度与证据归属遵循[AI-robust 规则](ai-robust.md)，不由验证深度推导。
- 高层只证明低层无法观察的接缝风险。
- 按独立风险选择最低充分验证，不做全组合穷举或重复证明。
- 组件恢复决策归 T1，真实后端事务与持久化恢复语义归 T2；使用真实后端或验证进程中断不自动成为产品 T3。
- 产品完整生产闭环归产品 T3；产品进程、应用镜像、部署配置、production profile 与产品级 recovery 不属于本仓验证面。

## 独立消费与组合

- 独立消费、必要 feature 组合与真实 provider 行为分别提供证据，不用其中一种代替其它证明。
- 覆盖基础能力、真实独立选择及有交互风险的支持组合；隔离依赖解析，避免其它消费者补齐缺失能力。
- 构建成功、artifact 可消费和实际发布是不同事实；发布证明绑定被验证的版本与 artifact 身份。
- package 与依赖闭包以构建事实验证；文档不充当包清单、删除完成证明或运行记录。

### 示例与隔离消费目录

- `crates/examples/` 持有不发布的最小使用示例，通过能力的公共 API 消费；不进入 Release Surface，
  不承接产品模型、认证策略、部署或生产 T3。各场景显式选择必要依赖与 feature；共享示例 package 的
  编译结果不能证明 feature 隔离。已有示例按相关实施项复用或迁移，不保留重复维护的同一场景。
- 按风险依次验证仓内可运行示例及结果断言、独立源码 consumer、固定候选 artifact consumer。
  优先复用同一场景源码；完整故障矩阵由已有组件 T1/T2 承担，artifact 层运行最低充分的消费路径。
- 仓库根目录 `rss-external-check/` 为 gitignore 的可再生执行目录。测试源码、模板与脚本仍提交在
  `crates/examples/`、对应测试 owner 或 `hack/`；该目录不持有唯一源码或唯一验收记录。
- 目录虽位于 Git checkout 内，consumer 必须各自声明独立 `[workspace]`、显式依赖和独立 lock，
  不加入主 workspace。各运行使用独立子目录和显式 `CARGO_TARGET_DIR`，核验祖先 Cargo 配置不会引入
  原源码依赖或隐式 feature；不得以 `.gitignore` 或目录名称代替隔离证明。
- 源码阶段可显式引用待验证源码；artifact 阶段仅允许精确候选包及其闭包，可使用指向解包 artifact 的
  path patch，禁止回到原 workspace 源码、internal package 或其它消费者补齐的依赖。正式验收绑定固定
  revision、version、archive digest 与实际命令结果；`cargo check` 不代表行为运行通过。
- RSS 拥有库级 example、T1/T2、package correctness，以及独立源码与固定候选 artifact 消费证明。
  各消费产品拥有自身 pin/lock、产品 CI、接入验收与生产 T3，职责遵循[项目范围](project-scope.md#产品拥有)。
  主仓 artifact proof 允许的解包 path patch 不决定或放宽产品自身的依赖来源与验收要求。

## 默认选择

- 普通 PR 验证改动所属 Cargo 包、其仓内反向依赖及必要 T2。移动文件覆盖旧、新路径的使用方，复制文件按新增目标选择。
- T2 风险组在 Cargo test target 入口文件头声明。以 `/* rss-ci` 独占一行开始、`*/` 结束，中间使用 TOML 的 `[[risk_group]]`。组身份由生产 `owner_package`、风险 `id` 和实际 consumer/profile 共同确定。默认选整个 binary、常规角色和 consumer 的默认 features。可用 `namespace` 限定 Rust 模块，用 `features` / `no_default_features` 指定独立构建。完整函数名由归档的 nextest 发现。
- `inputs` 是相对于生产 owner 的已知私有路径，`test_inputs` 是相对于 consumer 的测试模块路径。目录以斜杠结尾。私有路径整体由同一个生产 feature 编译时，可用 `inputs_feature` 声明该 Cargo feature；两侧分别核对实际消费者启用的 owner features。公共接口、schema、事务或未映射输入按两侧实际 Cargo 消费关系扩大。共享 fixture 按 Git 两侧读者和 rustc dep-info 选择，缺证据时扩大到相关目标。`brokers` 声明从 launcher 借用的共享 broker，`owns_containers = true` 声明组内测试自行创建容器。两者均无时直接运行。兼容入口在同一归档、角色与 ignored 类别内按实际所需共享资源合批。
- `role` 可取 regular、scale、measurement、child。常规 full 运行 regular；规模专项由 `scale_inputs`（owner 相对路径）、`workspace_inputs`（跨包路径）、测试变更、相关未知影响或显式选择触发。owner 内已证实独立的路径可在专项声明的 `scale_excludes` 中列出。用 `make ci CI_PART=tests CI_FILTER='binary(=local_projection) and test(/^partition_head::/)'` 复跑 Outbox 专项。measurement 必须显式筛选，并通过 `CI_MEASUREMENT` 提供含 baseline、load 和 configuration 的 JSON；测量参数只传给实际命中的 measurement 批次；child 由父测试精确启动，只计父入口。
- plan 记录选中或跳过的原因，build manifest 记录 SHA、独立归档、Cargo 参数、实际 features、平台和执行入口。选中组零匹配、角色冲突或制品身份错误均阻断执行。每批覆盖率仅接纳 nextest 实际运行测试时产生的 raw profile；列举和 fixture launcher 的计数单独处置。部署及产品 T3 仍归产品。
- result 按归档和批次对账 nextest 的完整入口名。launcher 单独报告共享 fixture 准备、子进程退出和清理。测试进程内创建独占资源时，失败保留 nextest 的入口判定，具体阶段查测试日志。执行中断且缺少回执的入口标为未确认，尚未启动的批次标为未运行。无容器批次的资源指标标为不适用。
- 成员 manifest 归所属包。新增 workspace 成员及专用锁记录时选择新增包；共享依赖声明或锁定解析改变时纳入实际受影响的已有包。
  独立消费验证由对应能力持有。共享 fixture 按变更前后引用它的测试包选择。
- 仅修改选包器、其回归测试和已识别文档时，运行 CI 脚本测试，Cargo 选包为空；混合提交按其余变更选择包。
- 工具链、workspace 全局编译设置或全局构建与测试输入改变，或无法确定文件归属、解析依赖时，回退全工作区。
- 全工作区回退、develop 和显式 full 执行完整常规测试与 80% 行覆盖率门禁；Outbox 规模实验按上述输入选择，未知影响时纳入；affected 不判定全工作区覆盖率。
- 范围与深度独立：deny 属于 develop 或显式 full；SemVer 由同一选择器按明确兼容承诺及影响闭包独立选择，
  PR/develop 使用 affected，显式 full 检查全部适用受保护包。未知影响保守扩大适用范围，不创建实验包兼容承诺。
- 不设置人为 CI 总时限；测试与资源操作保持有界等待。performance 须另有明确验证需求。
- candidate/release final-HEAD identity 验证只覆盖已接纳的 package artifact 与 release metadata；
  消费方应用装配、配置和运行计划漂移属于 External。
- performance 必须绑定已接纳的 library SLO；Markdown、聚合 receipt 和静态 inventory 不得冒充运行证据。

## No-new-work closeout

Closeout 只回读既有代码、测试和 JobResult，核对 canonical owner/selector，更新 traceability 并记录缺口。
不得新增产品代码、test carrier、benchmark、schema、selector、CI gate 或 receipt database。
缺 proof 时退回原 implementation owner；没有 owner 时另立实现项，closeout 不接管。
