<script setup lang="ts">
import { computed, ref, watch } from "vue";
import type { MeshStore } from "@/composables/useMesh";
import type { IpAssignmentConfig, NetworkSummary, PasskeySummary, Status } from "@/types/mesh";
import ModalDialog from "@/components/ModalDialog.vue";
import ConfirmDialog from "@/components/ConfirmDialog.vue";
import CreateNetworkModal from "@/components/CreateNetworkModal.vue";

const props = defineProps<{ mesh: MeshStore; session: Status }>();

const addKeyOpen = ref(false);
const keyLabel = ref("");
const deletingKey = ref<PasskeySummary>();
const createNetOpen = ref(false);
const renamingNet = ref<NetworkSummary>();
const renameInput = ref("");

// Dynamic IP assignment & pool editor state
const ipv4Auto = ref(true);
const ipv4Pools = ref<{ cidr: string; start: string; end: string }[]>([]);
const ipv6Rfc4193 = ref(false);
const ipv6Auto = ref(false);
const ipv6Pools = ref<{ cidr: string; start: string; end: string }[]>([]);
const innerMtu = ref<number | string>(1280);
const autoRaisedMtuNotice = ref(false);
let mtuBeforeAutoRaise: number | null = null;
const syncedNetworkUuid = ref("");
const syncedIpConfigJson = ref("");
const syncedMtuStr = ref("");
const syncedRemoteJson = ref("");

const ipv6Enabled = computed(
    () => ipv6Rfc4193.value || ipv6Pools.value.length > 0,
);

const hasIpv6Members = computed(() =>
    props.mesh.members.value.some(
        (m) =>
            m.status === "active" &&
            (m.managed_ips ?? []).some((ip) => ip.includes(":")),
    ),
);

const hasIpv6Routes = computed(() =>
    (props.mesh.overview.value?.routes ?? []).some((r) => r.cidr.includes(":")),
);

const parsedMtu = computed<number | null>(() => {
    const rawStr = String(innerMtu.value).trim();
    if (!rawStr) return null;
    const raw = Number(rawStr);
    if (!Number.isFinite(raw) || !Number.isInteger(raw)) return null;
    return raw;
});

function currentIpConfigSnapshot() {
    return JSON.stringify({
        ipv4Auto: ipv4Auto.value,
        ipv4Pools: ipv4Pools.value,
        ipv6Rfc4193: ipv6Rfc4193.value,
        ipv6Auto: ipv6Auto.value,
        ipv6Pools: ipv6Pools.value,
    });
}

function remoteSnapshotFromOverview() {
    const ov = props.mesh.overview.value;
    if (!ov) return "";
    return JSON.stringify({
        network_uuid: ov.network_uuid,
        ip_config: ov.ip_config,
        inner_mtu: ov.inner_mtu,
    });
}

const ipConfigDirty = computed(
    () =>
        Boolean(syncedIpConfigJson.value) &&
        currentIpConfigSnapshot() !== syncedIpConfigJson.value,
);

const mtuDirty = computed(
    () =>
        Boolean(syncedMtuStr.value) &&
        String(innerMtu.value).trim() !== syncedMtuStr.value,
);

const isDirty = computed(() => ipConfigDirty.value || mtuDirty.value);

const remoteChanged = computed(() => {
    const ov = props.mesh.overview.value;
    if (!ov || !isDirty.value) return false;
    if (ov.network_uuid !== syncedNetworkUuid.value) return false;
    return remoteSnapshotFromOverview() !== syncedRemoteJson.value;
});

const mtuValidationError = computed(() => {
    if (parsedMtu.value === null) return "请输入 576–1500 之间的有效整数";
    if (parsedMtu.value < 576 || parsedMtu.value > 1500) {
        return "Inner MTU 必须在 576 到 1500 字节之间";
    }
    if (parsedMtu.value < 1280) {
        if (ipv6Enabled.value) {
            return "启用 IPv6 时 Inner MTU 必须 ≥ 1280 字节";
        }
        if (hasIpv6Members.value && hasIpv6Routes.value) {
            return "当前仍有活跃成员使用 IPv6 地址且存在 IPv6 子网路由，Inner MTU 不可低于 1280 字节";
        }
        if (hasIpv6Members.value) {
            return "当前仍有活跃成员使用 IPv6 地址，需先移除成员 IPv6 后才能将 MTU 降至 1280 以下";
        }
        if (hasIpv6Routes.value) {
            return "当前仍存在 IPv6 子网路由，需先删除 IPv6 路由后才能将 MTU 降至 1280 以下";
        }
    }
    return "";
});

function ensureMtuForIpv6() {
    if (parsedMtu.value === null || parsedMtu.value < 1280) {
        if (mtuBeforeAutoRaise === null && parsedMtu.value !== null) {
            mtuBeforeAutoRaise = parsedMtu.value;
        }
        innerMtu.value = 1280;
        autoRaisedMtuNotice.value = true;
    }
}

function onManualMtuInput() {
    autoRaisedMtuNotice.value = false;
    mtuBeforeAutoRaise = null;
}

function setRecommendedMtu() {
    innerMtu.value = 1280;
    autoRaisedMtuNotice.value = false;
    mtuBeforeAutoRaise = null;
}

function applyOverviewToForm() {
    const ov = props.mesh.overview.value;
    if (!ov) return;
    syncedNetworkUuid.value = ov.network_uuid;
    const cfg = ov.ip_config;
    ipv4Auto.value = cfg.ipv4_auto_assign;
    ipv4Pools.value = (cfg.ipv4_pools ?? []).map((p) => ({
        cidr: p.cidr,
        start: p.start ?? "",
        end: p.end ?? "",
    }));
    ipv6Rfc4193.value = cfg.ipv6_rfc4193;
    ipv6Auto.value = cfg.ipv6_auto_assign;
    ipv6Pools.value = (cfg.ipv6_pools ?? []).map((p) => ({
        cidr: p.cidr,
        start: p.start ?? "",
        end: p.end ?? "",
    }));
    innerMtu.value = ov.inner_mtu;
    autoRaisedMtuNotice.value = false;
    mtuBeforeAutoRaise = null;
    syncedIpConfigJson.value = currentIpConfigSnapshot();
    syncedMtuStr.value = String(innerMtu.value).trim();
    syncedRemoteJson.value = remoteSnapshotFromOverview();
}

function syncFromOverview(force = false) {
    const ov = props.mesh.overview.value;
    if (!ov) return;
    const networkSwitched = ov.network_uuid !== syncedNetworkUuid.value;
    if (force || networkSwitched || !isDirty.value) {
        applyOverviewToForm();
    }
}

watch(() => props.mesh.overview.value, () => syncFromOverview(false), {
    immediate: true,
});

watch(isDirty, (dirty) => {
    if (!dirty && remoteSnapshotFromOverview() !== syncedRemoteJson.value) {
        applyOverviewToForm();
    }
});

watch(ipv6Rfc4193, (enabled) => {
    if (enabled) ensureMtuForIpv6();
});

watch(ipv6Enabled, (enabled) => {
    if (!enabled && autoRaisedMtuNotice.value) {
        if (parsedMtu.value === 1280 && mtuBeforeAutoRaise !== null) {
            innerMtu.value = mtuBeforeAutoRaise;
        }
        autoRaisedMtuNotice.value = false;
        mtuBeforeAutoRaise = null;
    }
});

function addV4Pool() {
    ipv4Pools.value.push({ cidr: "", start: "", end: "" });
}

function removeV4Pool(idx: number) {
    ipv4Pools.value.splice(idx, 1);
}

function addV6Pool() {
    ipv6Pools.value.push({ cidr: "", start: "", end: "" });
    ensureMtuForIpv6();
}

function removeV6Pool(idx: number) {
    ipv6Pools.value.splice(idx, 1);
}

async function saveIpConfig() {
    if (!isDirty.value) return;
    if (mtuValidationError.value || parsedMtu.value === null) {
        await props.mesh.run(async () => {
            throw new Error(mtuValidationError.value || "Inner MTU 无效");
        });
        return;
    }
    if (!ipConfigDirty.value && mtuDirty.value) {
        const ok = await props.mesh.handleUpdateMtu(parsedMtu.value);
        if (ok) {
            autoRaisedMtuNotice.value = false;
            syncFromOverview(true);
        }
        return;
    }
    if (
        ipv4Pools.value.some((p) => !p.cidr.trim()) ||
        ipv6Pools.value.some((p) => !p.cidr.trim())
    ) {
        await props.mesh.run(async () => {
            throw new Error("存在空的地址池 CIDR，请填写完整或先删除空白行");
        });
        return;
    }
    const cfg: IpAssignmentConfig = {
        ipv4_auto_assign: ipv4Auto.value,
        ipv4_pools: ipv4Pools.value.map((p) => ({
            cidr: p.cidr.trim(),
            start: p.start.trim() || null,
            end: p.end.trim() || null,
        })),
        ipv6_rfc4193: ipv6Rfc4193.value,
        ipv6_auto_assign: ipv6Auto.value,
        ipv6_pools: ipv6Pools.value.map((p) => ({
            cidr: p.cidr.trim(),
            start: p.start.trim() || null,
            end: p.end.trim() || null,
        })),
    };
    const ok = await props.mesh.handleUpdateIpConfig(
        cfg,
        mtuDirty.value ? parsedMtu.value : undefined,
    );
    if (ok) {
        autoRaisedMtuNotice.value = false;
        syncFromOverview(true);
    }
}

async function submitAddKey() {
    const name = keyLabel.value.trim();
    if (!name) return;
    if (await props.mesh.handleAddPasskey(name)) {
        keyLabel.value = "";
        addKeyOpen.value = false;
    }
}

async function confirmDeleteKey() {
    const target = deletingKey.value;
    if (!target) return;
    if (await props.mesh.handleDeletePasskey(target.id, target.label)) {
        deletingKey.value = undefined;
    }
}

function openRenameNet(net: NetworkSummary) {
    renamingNet.value = net;
    renameInput.value = net.name ?? "";
}

function closeRenameNet() {
    renamingNet.value = undefined;
    renameInput.value = "";
}

async function submitRenameNet() {
    const target = renamingNet.value;
    if (!target) return;
    const trimmed = renameInput.value.trim();
    const ok = await props.mesh.run(
        () => props.mesh.api.value.updateName(trimmed, target.network_uuid),
        trimmed ? `已将网络重命名为「${trimmed}」` : "已清除网络名称",
    );
    if (ok) closeRenameNet();
}
</script>

<template>
    <div class="page">
        <div class="page-head">
            <div>
                <h1>安全与设置</h1>
                <p class="sub">
                    管理当前网络的动态 IPv4/IPv6 地址池、WebAuthn
                    通行密钥与多网络列表
                </p>
            </div>
        </div>

        <!-- Dynamic Network IP Pools & IPv6 Config -->
        <section v-if="mesh.overview.value" class="card">
            <div class="peer-head">
                <div>
                    <h2>IP 分配与地址池</h2>
                    <p class="sub">
                        随时修改地址池与 IPv6 策略；修改不会影响已有成员
                        IP，仅作用于新成员或手动自动分配
                    </p>
                </div>
                <button
                    type="button"
                    class="primary btn-sm"
                    :disabled="mesh.busy.value || !isDirty"
                    @click="saveIpConfig"
                >
                    保存 IP 配置
                </button>
            </div>

            <div v-if="remoteChanged" class="callout callout-warn" style="margin-top: 12px">
                <div>
                    <strong>控制面配置已在外部更新</strong>
                    <span>当前保留了你尚未保存的表单修改，你可以继续保存覆盖，或放弃本地修改重新加载。</span>
                </div>
                <button
                    type="button"
                    class="btn-xs"
                    :disabled="mesh.busy.value"
                    @click="syncFromOverview(true)"
                >
                    放弃修改并刷新
                </button>
            </div>

            <div class="ip-config-grid">
                <!-- IPv4 Section -->
                <div class="ip-panel">
                    <div class="panel-head">
                        <h3>IPv4 自动分配</h3>
                        <button
                            type="button"
                            class="btn-xs"
                            :disabled="mesh.busy.value"
                            @click="addV4Pool"
                        >
                            + 新增 IPv4 池
                        </button>
                    </div>
                    <label class="check-row">
                        <input
                            v-model="ipv4Auto"
                            type="checkbox"
                            :disabled="mesh.busy.value"
                        />
                        <span>启用 IPv4 随机池自动分配</span>
                    </label>
                    <div v-if="!ipv4Pools.length" class="empty-inline muted">
                        暂无 IPv4 地址池（可仅使用 IPv6 或手动指定 IP）
                    </div>
                    <div v-else class="pool-list">
                        <div
                            v-for="(pool, idx) in ipv4Pools"
                            :key="`v4-${idx}`"
                            class="pool-row"
                        >
                            <input
                                v-model.trim="pool.cidr"
                                placeholder="CIDR 如 10.203.0.0/24"
                                :disabled="mesh.busy.value"
                                aria-label="IPv4 CIDR"
                            />
                            <input
                                v-model.trim="pool.start"
                                placeholder="起始 IP（可选）"
                                :disabled="mesh.busy.value"
                                aria-label="IPv4 起始地址"
                            />
                            <input
                                v-model.trim="pool.end"
                                placeholder="结束 IP（可选）"
                                :disabled="mesh.busy.value"
                                aria-label="IPv4 结束地址"
                            />
                            <button
                                type="button"
                                class="btn-xs btn-danger-ghost"
                                :disabled="mesh.busy.value"
                                @click="removeV4Pool(idx)"
                            >
                                删除
                            </button>
                        </div>
                    </div>
                </div>

                <!-- IPv6 Section -->
                <div class="ip-panel">
                    <div class="panel-head">
                        <h3>IPv6 自动分配</h3>
                        <button
                            type="button"
                            class="btn-xs"
                            :disabled="mesh.busy.value"
                            @click="addV6Pool"
                        >
                            + 新增 IPv6 池
                        </button>
                    </div>
                    <label class="check-row">
                        <input
                            v-model="ipv6Rfc4193"
                            type="checkbox"
                            :disabled="mesh.busy.value"
                        />
                        <span>启用 RFC4193 ULA 确定性分配</span>
                    </label>
                    <div class="rfc-preview mono">
                        <span class="muted">网络 RFC4193 前缀:</span>
                        <code>{{ mesh.overview.value.rfc4193_prefix }}</code>
                    </div>
                    <label class="check-row">
                        <input
                            v-model="ipv6Auto"
                            type="checkbox"
                            :disabled="mesh.busy.value"
                        />
                        <span>启用自定义 IPv6 地址池随机分配</span>
                    </label>
                    <div v-if="!ipv6Pools.length" class="empty-inline muted">
                        暂无自定义 IPv6 地址池
                    </div>
                    <div v-else class="pool-list">
                        <div
                            v-for="(pool, idx) in ipv6Pools"
                            :key="`v6-${idx}`"
                            class="pool-row"
                        >
                            <input
                                v-model.trim="pool.cidr"
                                placeholder="CIDR 如 fd00:203::/64"
                                :disabled="mesh.busy.value"
                                aria-label="IPv6 CIDR"
                            />
                            <input
                                v-model.trim="pool.start"
                                placeholder="起始 IPv6（可选）"
                                :disabled="mesh.busy.value"
                                aria-label="IPv6 起始地址"
                            />
                            <input
                                v-model.trim="pool.end"
                                placeholder="结束 IPv6（可选）"
                                :disabled="mesh.busy.value"
                                aria-label="IPv6 结束地址"
                            />
                            <button
                                type="button"
                                class="btn-xs btn-danger-ghost"
                                :disabled="mesh.busy.value"
                                @click="removeV6Pool(idx)"
                            >
                                删除
                            </button>
                        </div>
                    </div>
                </div>
            </div>

            <div class="mtu-bar">
                <div class="mtu-row">
                    <label class="field mtu-field">
                        <span>Inner MTU（字节）</span>
                        <input
                            v-model="innerMtu"
                            type="number"
                            min="576"
                            max="1500"
                            step="1"
                            :disabled="mesh.busy.value"
                            @input="onManualMtuInput"
                        />
                    </label>
                    <button
                        v-if="parsedMtu !== 1280"
                        type="button"
                        class="btn-sm mtu-preset-btn"
                        :disabled="mesh.busy.value"
                        @click="setRecommendedMtu"
                    >
                        设为 1280（IPv6 推荐）
                    </button>
                </div>
                <p v-if="mtuValidationError" class="mtu-msg mtu-msg-err">
                    {{ mtuValidationError }}
                </p>
                <p v-else-if="autoRaisedMtuNotice" class="mtu-msg">
                    启用 IPv6 已自动将 Inner MTU 调整为 1280 字节，点击右上角「保存 IP 配置」即可生效。
                </p>
                <small v-else class="muted">
                    启用 IPv6 时必须 ≥ 1280（推荐统一使用 1280，保存后各节点自动热更新）
                </small>
            </div>
        </section>

        <!-- Passkeys Section -->
        <section class="card table-card">
            <div class="peer-head">
                <div>
                    <h2>通行密钥 (Passkeys)</h2>
                    <p class="sub">
                        至少保留 1 把通行密钥以保护管理控制台 ·
                        {{ session.rp_origin }}
                    </p>
                </div>
                <button
                    type="button"
                    class="primary btn-sm"
                    :disabled="mesh.busy.value"
                    @click="addKeyOpen = true"
                >
                    + 绑定新 Passkey
                </button>
            </div>
            <div
                v-if="!mesh.overview.value?.passkeys.length"
                class="empty-state"
            >
                暂无通行密钥
            </div>
            <div v-else class="scroll">
                <table>
                    <thead>
                        <tr>
                            <th>设备备注</th>
                            <th>绑定时间</th>
                            <th class="col-actions">操作</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr
                            v-for="key in mesh.overview.value.passkeys"
                            :key="key.id"
                        >
                            <td>
                                <strong>{{ key.label }}</strong>
                            </td>
                            <td class="mono muted">
                                {{
                                    new Date(
                                        key.created_at * 1000,
                                    ).toLocaleString()
                                }}
                            </td>
                            <td class="col-actions">
                                <button
                                    type="button"
                                    class="btn-xs btn-danger-ghost"
                                    :disabled="
                                        mesh.busy.value ||
                                        mesh.overview.value.passkeys.length <= 1
                                    "
                                    :title="
                                        mesh.overview.value.passkeys.length <= 1
                                            ? '至少保留一把通行密钥'
                                            : '删除此密钥'
                                    "
                                    @click="deletingKey = key"
                                >
                                    删除
                                </button>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </section>

        <!-- Networks Management Section -->
        <section class="card table-card">
            <div class="peer-head">
                <div>
                    <h2>所有网络</h2>
                    <p class="sub">
                        当前控制面数据库共管理
                        {{ mesh.choices.value.length }} 个独立 Mesh 网络
                    </p>
                </div>
                <button
                    type="button"
                    class="btn-sm"
                    :disabled="mesh.busy.value"
                    @click="createNetOpen = true"
                >
                    + 新建网络
                </button>
            </div>
            <div class="scroll">
                <table>
                    <thead>
                        <tr>
                            <th>网络名称</th>
                            <th>Network ID</th>
                            <th>活跃 / 待审</th>
                            <th>MTU</th>
                            <th>Revision</th>
                            <th class="col-actions">操作</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr
                            v-for="n in mesh.choices.value"
                            :key="n.network_uuid"
                        >
                            <td :title="n.name">
                                {{ n.name || "未命名网络" }}
                            </td>
                            <td class="mono muted" :title="n.network_id">
                                {{ (n.network_id || n.network_uuid).slice(0, 18) }}…
                            </td>
                            <td class="mono">
                                {{ n.active_members }} / {{ n.pending_members }}
                            </td>
                            <td class="mono">{{ n.inner_mtu }}</td>
                            <td class="mono">#{{ n.revision }}</td>
                            <td class="col-actions">
                                <button
                                    type="button"
                                    class="btn-xs"
                                    :disabled="mesh.busy.value"
                                    @click="openRenameNet(n)"
                                >
                                    重命名
                                </button>
                                <span
                                    v-if="
                                        n.network_uuid === mesh.selected.value
                                    "
                                    class="tag tag-accent"
                                    >当前选中</span
                                >
                                <button
                                    v-else
                                    type="button"
                                    class="btn-xs"
                                    :disabled="mesh.busy.value"
                                    @click="mesh.switchNetwork(n.network_uuid)"
                                >
                                    切换
                                </button>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </section>

        <!-- Rename Network Modal -->
        <ModalDialog
            :open="!!renamingNet"
            title="修改网络名称"
            width="420px"
            @close="closeRenameNet"
        >
            <form
                v-if="renamingNet"
                class="form-stack"
                @submit.prevent="submitRenameNet"
            >
                <div class="info-box">
                    <strong>{{ renamingNet.name || "未命名网络" }}</strong>
                    <code class="mono">{{ renamingNet.network_uuid }}</code>
                </div>
                <label class="field">
                    <span>网络名称（最多 80 字符，留空则清除名称）</span>
                    <input
                        v-model="renameInput"
                        maxlength="80"
                        placeholder="例如 家庭内网 / Production"
                        :disabled="mesh.busy.value"
                    />
                    <small>仅修改展示名称，不影响 Network ID、密钥或已连接节点</small>
                </label>
                <div class="modal-actions">
                    <button
                        type="button"
                        :disabled="mesh.busy.value"
                        @click="closeRenameNet"
                    >
                        取消
                    </button>
                    <button
                        type="submit"
                        class="primary"
                        :disabled="mesh.busy.value"
                    >
                        保存名称
                    </button>
                </div>
            </form>
        </ModalDialog>

        <!-- Add Passkey Modal -->
        <ModalDialog
            :open="addKeyOpen"
            title="绑定备用 Passkey"
            width="420px"
            @close="addKeyOpen = false"
        >
            <form class="form-stack" @submit.prevent="submitAddKey">
                <label class="field">
                    <span>设备备注名</span>
                    <input
                        v-model="keyLabel"
                        required
                        maxlength="80"
                        placeholder="例如 YubiKey 5 / MacBook Touch ID"
                        :disabled="mesh.busy.value"
                        autofocus
                    />
                </label>
                <div class="modal-actions">
                    <button
                        type="button"
                        :disabled="mesh.busy.value"
                        @click="addKeyOpen = false"
                    >
                        取消
                    </button>
                    <button
                        type="submit"
                        class="primary"
                        :disabled="mesh.busy.value || !keyLabel.trim()"
                    >
                        开始设备验证
                    </button>
                </div>
            </form>
        </ModalDialog>

        <!-- Delete Passkey Confirm -->
        <ConfirmDialog
            :open="!!deletingKey"
            title="删除通行密钥"
            :message="`确定删除通行密钥「${deletingKey?.label}」？删除后该设备将无法用于解锁控制台。`"
            confirm-text="确认删除"
            danger
            :busy="mesh.busy.value"
            @cancel="deletingKey = undefined"
            @confirm="confirmDeleteKey"
        />

        <CreateNetworkModal
            :open="createNetOpen"
            :busy="mesh.busy.value"
            :on-create="mesh.handleCreateNetwork"
            @close="createNetOpen = false"
        />
    </div>
</template>

<style scoped>
.ip-config-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    margin-top: 14px;
}

.ip-panel {
    border: 1px solid var(--border);
    background: #000000;
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
}

.panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
}

.panel-head h3 {
    margin: 0;
    font-size: 13px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
}

.rfc-preview {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    font-size: 12px;
    padding: 6px 8px;
    border: 1px solid var(--border);
    background: var(--surface);
    overflow-wrap: anywhere;
}

.pool-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.pool-row {
    display: grid;
    grid-template-columns: minmax(0, 1.3fr) minmax(0, 1fr) minmax(0, 1fr) auto;
    gap: 6px;
    align-items: center;
}

.pool-row input {
    min-width: 0;
    font-size: 12px;
    padding: 6px 8px;
}

.empty-inline {
    padding: 10px;
    border: 1px dashed var(--border);
    font-size: 12px;
}

.mtu-bar {
    margin-top: 14px;
    padding-top: 14px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.mtu-row {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    flex-wrap: wrap;
}

.mtu-field {
    width: 240px;
    max-width: 100%;
}

.mtu-preset-btn {
    height: 36px;
}

.mtu-msg {
    margin: 0;
    font-size: 12.5px;
    color: #ffffff;
    padding: 8px 10px;
    border: 1px solid var(--border-strong);
    border-left: 3px solid #ffffff;
    background: #000000;
}

.mtu-msg-err {
    border-color: #ffffff;
    border-left-width: 4px;
}

.tag-v6 {
    margin-left: 6px;
}

@media (max-width: 900px) {
    .ip-config-grid {
        grid-template-columns: 1fr;
    }

    .pool-row {
        grid-template-columns: 1fr;
    }
}
</style>
