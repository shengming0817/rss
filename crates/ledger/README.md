# rss-ledger

RSS 工作区的可校验追加账本协议。外部消费者可固定 RSS Git 提交直接使用此库。四库均保留 `publish = false`。核心不依赖 PG、消息执行器或身份产品模型。

```rust
use rss_ledger::{Authenticator, AppendRequest, ChainId, KeyId, LedgerId, RecordId};
use rss_request_context::TenantId;
# fn main() -> Result<(), Box<dyn std::error::Error>> {
// 示例密钥仅用于演示；产品必须注入秘密随机材料。
let auth = Authenticator::new(KeyId::parse("example-key")?, vec![7; 32])?;
let ledger = LedgerId::new(TenantId::parse("10000000-0000-4000-8000-000000000001")?, ChainId::parse("events")?);
let request = AppendRequest::new(ledger.clone(), RecordId::parse("stable-record")?, b"exact bytes".to_vec())?;
let entry = auth.append(&request, None)?;
assert_eq!(auth.verify_chain(&ledger, &[entry])?.count(), 1);
# Ok(()) }
```

## V2 持久协议

每条新记录生成 32 字节随机盐。主体摘要为 SHA-256，依次输入
`rss.ledger.body` 加 NUL、固定长度的盐、带 u32 BE 长度的 UTF-8 record_id、
前驱的 32 字节 tag、u64 BE payload 长度及完整 payload。
认证器对 `rss.ledger.entry` 加 NUL、u16 BE 编码 2、租户 UUID 的 16 字节、
带 u32 BE 长度的 chain_id、u64 BE 序号、带 u32 BE 长度的 key_id 和主体摘要执行 HMAC-SHA256。
首条序号为零且前驱全零。完整读者从原条目重算摘要，受限追加者可以用锁定链尾的摘要验证同一个 tag。
盐仅随完整条目提供。重放按稳定 record_id 与原 payload 比较。载荷上限为 1 MiB。

每个 Authenticator 固定一个 key_id 及至少 32 字节的密钥。密钥输入用完清零，Debug 脱敏；
不宣称编译器/密码原语的全部内部临时状态均可清零。产品拥有随机密钥生成、注入、托管及轮转策略。
未知编码/密钥身份拒绝；key_id 不是轮转功能。同一链不支持跨密钥或编码代际追加。

## 编码读取计费

`Entry::encoded_len()` 无分配地计算完整记录的逻辑编码字节数：V2 固定开销
`V2_ENTRY_FIXED_BYTES`（159 字节）加三个身份的 UTF-8 字节和 payload 字节。
固定开销包含 完整记录的 framing、盐和 tag。
前驱按完整记录计费；该数值不表示 allocator 或进程内存占用，另行计算认证输入长度。

## 验证与信任来源

`Entry::from_parts` 只重建有界值，不提供认证证据；必须通过 Authenticator 验证。
`verify_chain` 从 genesis 开始，`verify_window` 可接收立即前驱，先验证前驱认证再验证连续窗口。
报告只描述输入中的已校验记录，不承诺存储持久性或输入完整性。空窗口验证零条记录，不能证明账本为空。

调用方拥有锚点信任决策。与记录同库读取的前驱不是外部可信 checkpoint；持钥方能重新计算认证。
HMAC 不提供对持钥方的不可抵赖性；局部链不能证明未截尾/漏记，也不提供 WORM 合规保证。

## 来源及状态

ref: RustCrypto/MACs hmac/src/lib.rs@hmac-v0.12.1
ref: RustCrypto/hashes sha2/src/lib.rs@sha2-v0.10.9
历史来源固定 `5b63e10a1b396b0ff70b7d1e6e55db296cd7a891`，仅提取链链接/窗口概念；
没有历史模型别名、旧编码兼容层或 FAIL_HASH。#2312 接纳，0.1 实验版本线，Rust API 尚无发布兼容承诺。
示例及 artifact 消费证明不代表已有生产消费者或实际发布。
