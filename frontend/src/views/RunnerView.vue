<template>
  <el-row :gutter="16">
    <!-- Left: Case selection -->
    <el-col :span="10">
      <el-card shadow="never">
        <template #header>
          <div class="card-header">
            <span>YAML 测试用例列表 ({{ selectedIds.length }}/{{ filteredCases.length }})</span>
            <el-button type="primary" :loading="running" @click="startRun">开始执行</el-button>
          </div>
        </template>

        <div class="filters">
          <el-select v-model="filterSuite" clearable placeholder="全部 Suite" style="width: 170px">
            <el-option label="rfc5357_control" value="rfc5357_control" />
            <el-option label="rfc5357_test" value="rfc5357_test" />
            <el-option label="twamp_light" value="twamp_light" />
          </el-select>
          <el-select v-model="filterLevel" clearable placeholder="全部 Level" style="width: 120px">
            <el-option label="MUST" value="MUST" />
            <el-option label="SHOULD" value="SHOULD" />
          </el-select>
          <el-button size="small" @click="selectAll">全选</el-button>
          <el-button size="small" @click="selectedIds = []">清空</el-button>
        </div>

        <el-table
          :data="filteredCases"
          height="520"
          border
          size="small"
          @selection-change="onSelectionChange"
          ref="tableRef"
        >
          <el-table-column type="selection" width="42" />
          <el-table-column prop="case_id" label="ID" width="95" />
          <el-table-column prop="level" label="级别" width="76">
            <template #default="{ row }">
              <el-tag :type="row.level === 'MUST' ? 'danger' : 'warning'" size="small">
                {{ row.level }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="title" label="标题" show-overflow-tooltip />
        </el-table>
      </el-card>
    </el-col>

    <!-- Right: Execution console & Hex Dump -->
    <el-col :span="14">
      <el-card shadow="never">
        <template #header>
          <div class="card-header">
            <span>执行控制台 <small v-if="currentRunId" class="run-id">({{ currentRunId }})</small></span>
            <el-tag v-if="running" type="warning">执行中</el-tag>
            <el-tag v-else-if="progress === 100 && currentRunId" type="success">已完成</el-tag>
          </div>
        </template>

        <el-progress :percentage="progress" :status="progress === 100 ? 'success' : undefined" style="margin-bottom: 12px" />

        <div class="log-panel" ref="logContainer">
          <div v-if="logs.length === 0" class="empty-tip">勾选左侧用例并点击“开始执行”查看实时状态机日志与报文 Hex Dump。</div>
          <div v-for="(item, idx) in logs" :key="idx" :class="['log-line', `lvl-${(item.level || 'INFO').toLowerCase()}`]">
            <span class="log-tag">[{{ item.case_id || 'SYS' }}]</span>
            <span>{{ item.message }}</span>
            <pre v-if="item.event && item.event.hex_dump" class="hex-box">{{ item.event.direction }} {{ item.event.action }} ({{ item.event.length }}B)&#10;{{ item.event.hex_dump }}</pre>
          </div>
        </div>
      </el-card>
    </el-col>
  </el-row>
</template>

<script setup>
import { ref, computed, onMounted, nextTick } from 'vue'
import { ElMessage } from 'element-plus'
import { fetchCases, createRun, openLogWebSocket } from '../api/index.js'

const props = defineProps({
  targetConfig: { type: Object, required: true }
})
const emit = defineEmits(['run-finished'])

const allCases = ref([])
const filterSuite = ref('')
const filterLevel = ref('')
const selectedIds = ref([])
const tableRef = ref(null)
const logContainer = ref(null)

const running = ref(false)
const progress = ref(0)
const currentRunId = ref('')
const logs = ref([])
let activeWs = null

const filteredCases = computed(() => {
  return allCases.value.filter((c) => {
    if (filterSuite.value && c.suite !== filterSuite.value) return false
    if (filterLevel.value && c.level !== filterLevel.value) return false
    return true
  })
})

onMounted(async () => {
  try {
    const res = await fetchCases()
    allCases.value = res.cases || []
    await nextTick()
    selectAll()
  } catch (err) {
    ElMessage.error(`加载用例失败: ${err.message}`)
  }
})

function onSelectionChange(rows) {
  selectedIds.value = rows.map((r) => r.case_id)
}

function selectAll() {
  if (!tableRef.value) return
  tableRef.value.clearSelection()
  filteredCases.value.forEach((row) => {
    tableRef.value.toggleRowSelection(row, true)
  })
}

async function startRun() {
  if (selectedIds.value.length === 0) {
    ElMessage.warning('请至少勾选一条测试用例')
    return
  }
  logs.value = []
  progress.value = 0
  running.value = true

  if (activeWs) {
    activeWs.close()
    activeWs = null
  }

  try {
    const resp = await createRun({
      ...props.targetConfig,
      case_ids: selectedIds.value
    })
    currentRunId.value = resp.run_id
    activeWs = openLogWebSocket(
      resp.run_id,
      async (msg) => {
        if (msg.type === 'progress') {
          progress.value = Math.round(((msg.current - 1) / Math.max(1, msg.total)) * 100)
          return
        }
        if (msg.type === 'case_done') {
          return
        }
        if (msg.type === 'run_start') {
          logs.value.push({ level: 'INFO', case_id: 'RUN', message: `任务启动，目标 ${msg.target_ip}，共 ${msg.total} 条用例` })
        } else if (msg.type === 'run_done') {
          progress.value = 100
          running.value = false
          logs.value.push({
            level: msg.failed === 0 && msg.error === 0 ? 'INFO' : 'WARN',
            case_id: 'DONE',
            message: `全部完成: 通过 ${msg.passed}/${msg.total}, 失败 ${msg.failed}, 错误 ${msg.error}`
          })
          emit('run-finished', resp.run_id)
        } else if (msg.message) {
          logs.value.push(msg)
        }
        await nextTick()
        if (logContainer.value) {
          logContainer.value.scrollTop = logContainer.value.scrollHeight
        }
      },
      () => {
        if (running.value) running.value = false
      }
    )
  } catch (err) {
    running.value = false
    ElMessage.error(`启动测试失败: ${err.message}`)
  }
}
</script>

<style scoped>
.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-weight: 600;
}
.run-id {
  font-weight: normal;
  color: #909399;
}
.filters {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
  align-items: center;
}
.log-panel {
  height: 510px;
  overflow-y: auto;
  background: #1e222a;
  color: #dcdfe6;
  padding: 12px;
  border-radius: 4px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
}
.empty-tip {
  color: #7f848e;
}
.log-line {
  margin-bottom: 6px;
  line-height: 1.5;
}
.log-tag {
  color: #61afef;
  margin-right: 6px;
}
.lvl-warn {
  color: #e5c07b;
}
.lvl-error {
  color: #e06c75;
}
.hex-box {
  margin: 4px 0 8px 16px;
  padding: 6px 10px;
  background: #282c34;
  border-left: 3px solid #61afef;
  color: #98c379;
  font-size: 11px;
  overflow-x: auto;
}
</style>
