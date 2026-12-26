<template>
  <el-container class="layout-root">
    <el-header class="layout-header">
      <div class="brand">
        <span class="brand-badge">RFC 5357</span>
        <span class="brand-title">TWAMP / TWAMP Light 自动化协议一致性测试平台</span>
      </div>
      <el-menu mode="horizontal" :default-active="activeTab" :ellipsis="false" @select="activeTab = $event">
        <el-menu-item index="config">被测件配置</el-menu-item>
        <el-menu-item index="runner">用例执行台</el-menu-item>
        <el-menu-item index="report">测试报告</el-menu-item>
      </el-menu>
    </el-header>

    <el-main class="layout-main">
      <ConfigView
        v-show="activeTab === 'config'"
        v-model:config="targetConfig"
        @saved="activeTab = 'runner'"
      />
      <RunnerView
        v-show="activeTab === 'runner'"
        :target-config="targetConfig"
        @run-finished="onRunFinished"
      />
      <ReportView
        v-show="activeTab === 'report'"
        :initial-run-id="latestRunId"
        :refresh-token="reportRefreshToken"
      />
    </el-main>
  </el-container>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import ConfigView from './views/ConfigView.vue'
import RunnerView from './views/RunnerView.vue'
import ReportView from './views/ReportView.vue'
import { fetchDefaultConfig } from './api/index.js'

const activeTab = ref('config')
const latestRunId = ref('')
const reportRefreshToken = ref(0)

const targetConfig = ref({
  target_ip: '127.0.0.1',
  ip_version: 'auto',
  control_port: 862,
  light_port: 862,
  iface: 'eth0',
  timeout_ms: 3000,
  enable_scapy: true,
  capture_enabled: true
})

onMounted(async () => {
  try {
    const cfg = await fetchDefaultConfig()
    if (cfg.target) {
      targetConfig.value.target_ip = cfg.target.ip || '127.0.0.1'
      targetConfig.value.ip_version = cfg.target.ip_version || 'auto'
      targetConfig.value.control_port = cfg.target.control_port ?? 862
      targetConfig.value.light_port = cfg.target.light_port ?? 862
    }
    if (cfg.network) {
      targetConfig.value.iface = cfg.network.iface || 'eth0'
      targetConfig.value.timeout_ms = cfg.network.timeout_ms ?? 3000
      targetConfig.value.enable_scapy = cfg.network.enable_scapy ?? true
    }
    if (cfg.capture) {
      targetConfig.value.capture_enabled = cfg.capture.enabled ?? true
    }
  } catch {
    // Keep defaults if backend is not yet reachable
  }
})

function onRunFinished(runId) {
  latestRunId.value = runId
  reportRefreshToken.value += 1
}
</script>

<style>
html, body, #app {
  margin: 0;
  padding: 0;
  height: 100%;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
  background: #f5f7fa;
}
.layout-root {
  min-height: 100vh;
}
.layout-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  background: #ffffff;
  border-bottom: 1px solid #e4e7ed;
  padding: 0 24px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
}
.brand-badge {
  background: #409eff;
  color: #fff;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 12px;
  font-weight: 600;
}
.brand-title {
  font-size: 16px;
  font-weight: 600;
  color: #303133;
}
.layout-main {
  max-width: 1440px;
  width: 100%;
  margin: 0 auto;
  padding: 20px;
}
</style>
