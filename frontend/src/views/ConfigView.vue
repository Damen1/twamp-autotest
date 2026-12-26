<template>
  <el-card shadow="never">
    <template #header>
      <div class="card-header">
        <span>被测基站 (TWAMP Responder / Reflector) 参数配置</span>
        <el-tag type="info">Unauthenticated Mode (0x01)</el-tag>
      </div>
    </template>

    <el-form :model="localCfg" label-width="180px" style="max-width: 680px">
      <el-form-item label="目标基站 IP 地址">
        <el-input v-model="localCfg.target_ip" placeholder="例如 192.168.10.1 或 2001:db8::1" />
      </el-form-item>

      <el-form-item label="IP 协议版本">
        <el-radio-group v-model="localCfg.ip_version">
          <el-radio-button label="auto">自动识别</el-radio-button>
          <el-radio-button label="ipv4">IPv4</el-radio-button>
          <el-radio-button label="ipv6">IPv6</el-radio-button>
        </el-radio-group>
      </el-form-item>

      <el-form-item label="TWAMP-Control TCP 端口">
        <el-input-number v-model="localCfg.control_port" :min="1" :max="65535" />
      </el-form-item>

      <el-form-item label="TWAMP Light UDP 端口">
        <el-input-number v-model="localCfg.light_port" :min="1" :max="65535" />
      </el-form-item>

      <el-form-item label="发包与抓包网卡">
        <el-input v-model="localCfg.iface" placeholder="例如 eth0 / eth1 / lo" />
      </el-form-item>

      <el-form-item label="单步超时时间 (ms)">
        <el-input-number v-model="localCfg.timeout_ms" :min="100" :max="60000" :step="500" />
      </el-form-item>

      <el-form-item label="启用 Scapy 构造 IP 头">
        <el-switch v-model="localCfg.enable_scapy" />
        <span class="hint">需要 root 或 cap_net_raw 权限；无权限时自动降级为原生 Socket 选项</span>
      </el-form-item>

      <el-form-item label="启用 tcpdump 旁路抓包">
        <el-switch v-model="localCfg.capture_enabled" />
        <span class="hint">按用例生成 &lt;run_id&gt;_&lt;case_id&gt;.pcap</span>
      </el-form-item>

      <el-form-item>
        <el-button type="primary" @click="saveAndNext">保存配置并前往执行台</el-button>
      </el-form-item>
    </el-form>
  </el-card>
</template>

<script setup>
import { reactive, watch } from 'vue'
import { ElMessage } from 'element-plus'

const props = defineProps({
  config: { type: Object, required: true }
})
const emit = defineEmits(['update:config', 'saved'])

const localCfg = reactive({ ...props.config })

watch(
  () => props.config,
  (val) => {
    Object.assign(localCfg, val)
  },
  { deep: true }
)

function saveAndNext() {
  if (!localCfg.target_ip.trim()) {
    ElMessage.warning('请填写目标基站 IP 地址')
    return
  }
  emit('update:config', { ...localCfg })
  ElMessage.success('配置已保存')
  emit('saved')
}
</script>

<style scoped>
.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-weight: 600;
}
.hint {
  margin-left: 12px;
  font-size: 12px;
  color: #909399;
}
</style>
