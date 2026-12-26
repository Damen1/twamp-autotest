<template>
  <div>
    <el-card shadow="never" style="margin-bottom: 16px">
      <div class="toolbar">
        <span>选择历史批次：</span>
        <el-select v-model="selectedRunId" placeholder="请选择测试批次" style="width: 360px" @change="loadRun">
          <el-option
            v-for="r in runs"
            :key="r.run_id"
            :label="`${r.run_id} | ${r.target_ip} | 通过率 ${r.pass_rate}%`"
            :value="r.run_id"
          />
        </el-select>
        <el-button @click="loadRuns">刷新列表</el-button>
      </div>
    </el-card>

    <el-row :gutter="16" style="margin-bottom: 16px">
      <el-col :span="8">
        <el-card shadow="never">
          <div ref="pieRef" class="chart-box"></div>
        </el-card>
      </el-col>
      <el-col :span="8">
        <el-card shadow="never">
          <div ref="barRef" class="chart-box"></div>
        </el-card>
      </el-col>
      <el-col :span="8">
        <el-card shadow="never">
          <div ref="lineRef" class="chart-box"></div>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never" v-if="runDetail">
      <template #header>
        <div class="card-header">
          <span>用例结果明细 ({{ runDetail.passed_cases }}/{{ runDetail.total_cases }} 通过)</span>
          <el-tag>{{ runDetail.ip_version.toUpperCase() }} - {{ runDetail.target_ip }}</el-tag>
        </div>
      </template>

      <el-table :data="runDetail.cases" border row-key="case_id">
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="expand-box">
              <h4>预期 vs 实际字段 Diff 对比</h4>
              <el-table :data="row.diffs" size="small" border style="margin-bottom: 12px">
                <el-table-column prop="field" label="校验字段" width="220" />
                <el-table-column prop="expected" label="预期值" />
                <el-table-column prop="actual" label="实际值" />
                <el-table-column label="结果" width="90">
                  <template #default="{ row: d }">
                    <el-tag :type="d.passed ? 'success' : 'danger'" size="small">
                      {{ d.passed ? 'PASS' : 'FAIL' }}
                    </el-tag>
                  </template>
                </el-table-column>
              </el-table>

              <div v-if="row.test_summary" class="metrics-row">
                <el-tag type="info">发送: {{ row.test_summary.sent_count }}</el-tag>
                <el-tag type="info">接收: {{ row.test_summary.received_count }}</el-tag>
                <el-tag type="info">丢包率: {{ row.test_summary.loss_rate_pct }}%</el-tag>
                <el-tag type="info">平均 RTT: {{ row.test_summary.rtt_ms_avg ?? '-' }} ms</el-tag>
                <el-tag type="info">乱序: {{ row.test_summary.out_of_order_count }}</el-tag>
              </div>
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="case_id" label="用例 ID" width="110" />
        <el-table-column prop="suite" label="Suite" width="140" />
        <el-table-column prop="level" label="级别" width="80" />
        <el-table-column prop="rfc_ref" label="RFC 引用" width="170" />
        <el-table-column prop="title" label="标题" show-overflow-tooltip />
        <el-table-column prop="duration_ms" label="耗时(ms)" width="95" />
        <el-table-column label="状态" width="90">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ row.status.toUpperCase() }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="PCAP" width="110">
          <template #default="{ row }">
            <el-link
              v-if="row.pcap_file"
              type="primary"
              :href="getPcapDownloadUrl(runDetail.run_id, row.case_id)"
              target="_blank"
            >
              下载 PCAP
            </el-link>
            <span v-else class="muted">无</span>
          </template>
        </el-table-column>
      </el-table>
    </el-card>
  </div>
</template>

<script setup>
import { ref, watch, onMounted, nextTick } from 'vue'
import * as echarts from 'echarts'
import { fetchRuns, fetchRunDetail, getPcapDownloadUrl } from '../api/index.js'

const props = defineProps({
  initialRunId: { type: String, default: '' },
  refreshToken: { type: Number, default: 0 }
})

const runs = ref([])
const selectedRunId = ref('')
const runDetail = ref(null)

const pieRef = ref(null)
const barRef = ref(null)
const lineRef = ref(null)
let pieChart = null
let barChart = null
let lineChart = null

function statusType(status) {
  if (status === 'passed') return 'success'
  if (status === 'failed') return 'danger'
  return 'warning'
}

async function loadRuns() {
  const res = await fetchRuns(50)
  runs.value = res.runs || []
  if (props.initialRunId && runs.value.some((r) => r.run_id === props.initialRunId)) {
    selectedRunId.value = props.initialRunId
  } else if (!selectedRunId.value && runs.value.length > 0) {
    selectedRunId.value = runs.value[0].run_id
  }
  if (selectedRunId.value) {
    await loadRun(selectedRunId.value)
  }
}

async function loadRun(runId) {
  if (!runId) return
  runDetail.value = await fetchRunDetail(runId)
  await nextTick()
  renderCharts()
}

function renderCharts() {
  if (!runDetail.value) return
  const d = runDetail.value

  if (pieRef.value) {
    pieChart = pieChart || echarts.init(pieRef.value)
    pieChart.setOption({
      title: { text: '通过率分布', left: 'center', textStyle: { fontSize: 14 } },
      tooltip: { trigger: 'item' },
      series: [
        {
          type: 'pie',
          radius: '60%',
          data: [
            { value: d.passed_cases, name: '通过', itemStyle: { color: '#67c23a' } },
            { value: d.failed_cases, name: '失败', itemStyle: { color: '#f56c6c' } },
            { value: d.error_cases, name: '错误', itemStyle: { color: '#e6a23c' } }
          ]
        }
      ]
    })
  }

  if (barRef.value) {
    barChart = barChart || echarts.init(barRef.value)
    const byLevel = (d.summary && d.summary.by_level) || {}
    const levels = ['MUST', 'SHOULD']
    barChart.setOption({
      title: { text: 'MUST / SHOULD 覆盖率', left: 'center', textStyle: { fontSize: 14 } },
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0 },
      xAxis: { type: 'category', data: levels },
      yAxis: { type: 'value', minInterval: 1 },
      series: [
        { name: '通过', type: 'bar', stack: 's', data: levels.map((l) => (byLevel[l]?.passed || 0)), itemStyle: { color: '#67c23a' } },
        { name: '失败', type: 'bar', stack: 's', data: levels.map((l) => (byLevel[l]?.failed || 0)), itemStyle: { color: '#f56c6c' } }
      ]
    })
  }

  if (lineRef.value) {
    lineChart = lineChart || echarts.init(lineRef.value)
    const rttPoints = []
    const labels = []
    for (const c of d.cases || []) {
      if (c.test_summary && Array.isArray(c.test_summary.rtts_ms)) {
        c.test_summary.rtts_ms.forEach((v, idx) => {
          labels.push(`${c.case_id}#${idx}`)
          rttPoints.push(v)
        })
      }
    }
    lineChart.setOption({
      title: { text: 'Test 平面 RTT (ms)', left: 'center', textStyle: { fontSize: 14 } },
      tooltip: { trigger: 'axis' },
      xAxis: { type: 'category', data: labels },
      yAxis: { type: 'value', name: 'ms' },
      series: [{ name: 'RTT', type: 'line', smooth: true, data: rttPoints, itemStyle: { color: '#409eff' } }]
    })
  }
}

watch(
  () => props.refreshToken,
  () => {
    loadRuns()
  }
)

onMounted(() => {
  loadRuns()
})
</script>

<style scoped>
.toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
}
.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-weight: 600;
}
.chart-box {
  height: 260px;
  width: 100%;
}
.expand-box {
  padding: 12px 20px;
  background: #fafafa;
}
.metrics-row {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}
.muted {
  color: #c0c4cc;
  font-size: 12px;
}
</style>
