# AGENTS.md

本文件记录本仓库的开发约束、前端视觉验收规则与踩坑经验，所有后续修改必须遵守。

## 1. 前端视觉与交互审查（必查）

- **禁止只做静态截图检查**：视觉检查必须在真实浏览器中逐项验证**交互态**，至少包括：
  1. 鼠标实际悬停（`.hover()`）在普通按钮、主要按钮、**已选中下拉项**、**未选中下拉项**、**当前激活 Tab**、未激活 Tab 及卡片上，并校验计算后的 `background-color` 与 `color` 对比度，严禁出现黑底黑字或白底白字。
  2. 键盘焦点（`:focus-visible`）、弹窗/下拉框展开与 `Esc`/点击外部关闭、以及桌面（`1280×800`）与移动端（`390×844`）零横向溢出（`scrollWidth <= clientWidth`）。
- **CSS 选择器优先级隔离**：
  - 严禁让通用的 `button:hover:not(:disabled)`（优先级 `(0, 3, 1)`）直接作用于自定义组件按钮（如 `.select-option`、`.tab-btn`），否则会覆盖 `.is-selected` / `.active`（优先级 `(0, 2, 0)`）的背景色导致文字不可读。
  - 凡是以 `<button>` 实现的自定义选项/Tab 组件，必须从通用 `button:hover` 中排除，并显式定义**默认 / 选中 / 悬停未选中 / 悬停已选中 / 禁用**五种状态的背景与文字色。
- **Vue 多根节点属性透传**：
  - 包含 `<Teleport>` 等多根节点的组件（如 `SelectMenu.vue`），必须显式声明 `defineOptions({ inheritAttrs: false })` 并将 `v-bind="$attrs"` 绑定到实际触发元素上，防止外部传入的 `class` 丢失。
- **禁止原生 `<select>`**：统一使用自定义 `SelectMenu.vue`，保持直角锐利黑白风格一致且支持弹窗内 `Teleport` 定位。

## 2. 前端风格、结构与动效

- **视觉风格**：直角锐利黑白风（全局 `0px` 圆角、纯黑 `#000` / 炭黑 `#0a0a0a` / 纯白 `#fff` 高对比体系、等宽 `tabular-nums`）。
- **目录结构**：保持 `web/src/` 分层（`views/`、`components/`、`composables/`、`services/`、`types/`、`styles/`），使用 `@/*` 路径别名。
- **动效规范**：
  - 仅动画复合层属性 `transform` / `opacity`（颜色切换显式列出属性），禁止 `transition: all`、`scale(0)` 与 `ease-in`。
  - 所有 `:hover` 动效必须包裹在 `@media (hover: hover) and (pointer: fine)` 中，并配套 `@media (prefers-reduced-motion: reduce)` 降级为纯透明度过渡。
  - 高频刷新的数据表格（如 5 秒轮询的路径表、搜索过滤结果）不做位移动画。

## 3. 构建、嵌入与测试

- `web/dist` 在编译期由 `crates/mesh-cli/build.rs` 使用纯 Rust Brotli（`quality=11`）预压缩并嵌入 `mesh` 二进制。
- 修改前端后必须执行 `cd web && npm run build`，再运行 `cargo test -p mesh-cli` 验证嵌入资源、缓存标头与管理接口。
- 面向目标主机发布时优先使用 `musl` 静态编译（`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`）；OpenWrt / ImmortalWrt 节点状态目录必须放在持久化路径（如 `/etc/mesh`），不要放在 `/var`（tmpfs）。
