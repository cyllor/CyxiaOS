# F02 CI：固定原始退休反例，去除浅克隆依赖

`84b29337b4dd4bb91e1a57afbbc5094f13a6c43f` 的 native-owner host 作业执行429个
Python方法，427个通过、2个发生输入错误。两项既有RED行为复现通过 `git show`
读取历史源码；Actions浅克隆没有这两个历史对象，因而还没编译反例便退出128。

原作业：<https://github.com/cyllor/CyxiaOS/actions/runs/49342838837/job/151842834557>。
错误原文摘录保留在 `evidence/f02-ci-retirement-history-20261214/ci-failure-excerpt.log`。

本项把两段原始生产函数作为有来源的只读测试输入随版本保存。提取方法与原测试
完全相同，分别来自审核基线 `4cbf7c5a946ab036a4cd0b1545e7dace2f9e500d` 和
首次退休修复 `aab2b912d731d31912cbef6167b1443ad09c1dfe`。manifest记录完整提交、
原路径、Git blob、整文件SHA-256及片段SHA-256；测试在编译前检查片段固定散列。

原有两项行为、断言和预期失败退出101保持：旧child wrapper持metadata等待，
旧group终态发布缺少独立Recovery供给。当前生产实现、限额和正式判定没有修改。
该测试输入目录加入原CI path filters；运行测试不需要历史Git对象或联网取源码。

验证把 `GIT_OBJECT_DIRECTORY` 指向空目录并清空alternate object路径，确认两份
旧对象均不可读取；在同一环境运行两项原RED测试，两个Python方法通过，其中
原始Rust反例各按既有预期失败。随后逐字比对固定片段与原 `git show + block()`
提取结果，两者一致。验证输出、Git对象不可用结果及来源核对保存在同名证据目录。

这是CI输入可重现性修复，不是新的native运行或进程退休验收。完整新CI结果应以
本提交的GitHub作业为准，既有Guest失败继续保留。
