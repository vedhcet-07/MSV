import { useState, useEffect } from 'react'
import {
  BarChart2,
  Network,
  Loader2,
  AlertTriangle,
  Zap,
  Circle,
  Upload,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { getGraphData, buildGraph, getBlastRadius, simulateAttack } from '../api'
import type { GraphNode, GraphEdge } from '../types'

// ── Color map for severity/type ───────────────────────────────────────────────

const COLOR_MAP: Record<string, string> = {
  red: '#ef4444',
  orange: '#f97316',
  yellow: '#eab308',
  green: '#00c97a',
  grey: '#6b7280',
}

function nodeColor(node: GraphNode): string {
  return COLOR_MAP[node.color] || COLOR_MAP.grey
}

// ── Demo nodes (fallback when no graph data loaded) ───────────────────────────

const DEMO_NODES: GraphNode[] = [
  { id: 'auth_service', label: 'auth-service', type: 'file', color: 'red', findings: [] },
  { id: 'db_layer', label: 'db-layer', type: 'resource', color: 'orange', findings: [] },
  { id: 'iam_admin', label: 'iam::AdminRole', type: 'iam_role', color: 'red', findings: [] },
  { id: 'api_gateway', label: 'api-gateway', type: 'resource', color: 'yellow', findings: [] },
  { id: 'lambda_fn', label: 'lambda::scanFn', type: 'resource', color: 'orange', findings: [] },
  { id: 'storage_bucket', label: 's3::findings', type: 'resource', color: 'green', findings: [] },
  { id: 'vpc_config', label: 'vpc-main', type: 'resource', color: 'green', findings: [] },
]

// ── SVG graph canvas ──────────────────────────────────────────────────────────

function GraphCanvas({
  nodes,
  selectedNode,
  blastResult,
}: {
  nodes: GraphNode[]
  selectedNode: string
  blastResult: { red: string[]; orange: string[]; green: string[] } | null
}) {

  function blastColor(node: GraphNode): string {
    if (!blastResult) return nodeColor(node)
    const key = node.label || node.id
    if (blastResult.red.includes(key) || blastResult.red.includes(node.id)) return COLOR_MAP.red
    if (blastResult.orange.includes(key) || blastResult.orange.includes(node.id)) return COLOR_MAP.orange
    if (blastResult.green.includes(key) || blastResult.green.includes(node.id)) return COLOR_MAP.green
    // Node not in any blast bucket — dim it
    return COLOR_MAP.grey
  }

  const cx = 420, cy = 220, r = 160

  const positions = nodes.map((node, i) => {
    if (i === 0) return { x: cx, y: cy, ...node }
    const angle = ((i - 1) / Math.max(nodes.length - 1, 1)) * 2 * Math.PI
    return { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle), ...node }
  })

  return (
    <svg width="100%" height="100%" viewBox="0 0 840 440" style={{ display: 'block' }}>
      {/* Edges */}
      {positions.slice(1).map((pos, i) => (
        <line
          key={i}
          x1={positions[0].x} y1={positions[0].y}
          x2={pos.x} y2={pos.y}
          stroke={nodeColor(pos) === '#ef4444' ? 'rgba(239,68,68,0.25)' : 'rgba(0,201,122,0.15)'}
          strokeWidth="1.5"
          strokeDasharray="4 3"
        />
      ))}

      {/* Nodes */}
      {positions.map(pos => {
        const isSelected = selectedNode === pos.id
        const col = blastColor(pos)
        return (
          <g key={pos.id}>
            <circle
              cx={pos.x} cy={pos.y} r={isSelected ? 26 : 20}
              fill={col + '22'}
              stroke={isSelected ? col : col + '88'}
              strokeWidth={isSelected ? 2.5 : 1.5}
            />
            <circle cx={pos.x} cy={pos.y} r={6} fill={col} />
            <text
              x={pos.x} y={pos.y + 34}
              textAnchor="middle"
              fill="#8aaa98"
              fontSize="10"
              fontFamily="'JetBrains Mono', monospace"
            >
              {pos.label}
            </text>
          </g>
        )
      })}

      {/* Watermark */}
      <text x="20" y="430" fill="rgba(0,201,122,0.15)" fontSize="11" fontFamily="Inter,sans-serif">
        ButterFence Security Graph
      </text>
    </svg>
  )
}

// ── Main component ─────────────────────────────────────────────────────────────

export default function SecurityGraphPage() {
  const { accessToken } = useAuth()

  // Graph data state
  const [nodes, setNodes] = useState<GraphNode[]>([])
  const [_edges, setEdges] = useState<GraphEdge[]>([])
  const [isLoadingGraph, setIsLoadingGraph] = useState(false)
  const [graphSource, setGraphSource] = useState<'api' | 'demo'>('demo')

  // IaC file for building graph
  const [iacFile, setIacFile] = useState<File | null>(null)
  const [isBuilding, setIsBuilding] = useState(false)

  // Interaction state
  const [selectedNode, setSelectedNode] = useState('')
  const [blastResult, setBlastResult] = useState<{ red: string[]; orange: string[]; green: string[] } | null>(null)
  const [narrative, setNarrative] = useState<string | null>(null)
  const [isSimulating, setIsSimulating] = useState(false)
  const [isBlasting, setIsBlasting] = useState(false)

  // Effective nodes to display
  const displayNodes = nodes.length > 0 ? nodes : DEMO_NODES

  // Load graph data on mount
  useEffect(() => {
    if (!accessToken) return
    setIsLoadingGraph(true)
    getGraphData(accessToken)
      .then(data => {
        if (data.nodes && data.nodes.length > 0) {
          setNodes(data.nodes)
          setEdges(data.edges || [])
          setSelectedNode(data.nodes[0].id)
          setGraphSource('api')
        } else {
          setSelectedNode(DEMO_NODES[0].id)
          setGraphSource('demo')
        }
      })
      .catch(() => {
        setSelectedNode(DEMO_NODES[0].id)
        setGraphSource('demo')
      })
      .finally(() => setIsLoadingGraph(false))
  }, [accessToken])

  // Build graph from uploaded IaC file
  const handleBuildGraph = async () => {
    if (!accessToken) return
    setIsBuilding(true)
    try {
      await buildGraph(accessToken, undefined, iacFile || undefined)
      // Reload graph data after build
      const data = await getGraphData(accessToken)
      if (data.nodes && data.nodes.length > 0) {
        setNodes(data.nodes)
        setEdges(data.edges || [])
        setSelectedNode(data.nodes[0].id)
        setGraphSource('api')
      }
    } catch {
      // If build fails, keep existing state
    } finally {
      setIsBuilding(false)
    }
  }

  const handleBlastRadius = async () => {
    setIsBlasting(true)
    setBlastResult(null)
    try {
      const result = await getBlastRadius(accessToken, selectedNode)
      setBlastResult(result)
    } catch {
      // demo fallback
      setBlastResult({
        red: ['auth-service', 'iam::AdminRole'],
        orange: ['db-layer', 'lambda::scanFn', 'api-gateway'],
        green: ['s3::findings', 'vpc-main'],
      })
    } finally {
      setIsBlasting(false)
    }
  }

  const handleSimulate = async () => {
    setIsSimulating(true)
    setNarrative(null)
    try {
      const result = await simulateAttack(accessToken, selectedNode)
      setNarrative(result.narrative)
    } catch (e: any) {
      setNarrative(`Error: Failed to simulate attack path via LLM.\nDetails: ${e.message}`)
    } finally {
      setIsSimulating(false)
    }
  }

  return (
    <div className="bf-panel">

      {/* ── Header ── */}
      <div className="bf-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Network size={18} color="var(--bf-green)" strokeWidth={2} />
          <h1 className="bf-panel-title">Security Graph</h1>
          {graphSource === 'demo' && nodes.length === 0 && (
            <span style={{
              fontSize: '10.5px',
              padding: '2px 8px',
              borderRadius: '999px',
              background: 'rgba(234,179,8,0.12)',
              color: '#eab308',
              fontWeight: 600,
              border: '1px solid rgba(234,179,8,0.25)',
            }}>
              Demo
            </span>
          )}
        </div>
        {/* Legend */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '16px', fontSize: '12px', color: 'var(--text-muted)' }}>
          {[
            { color: '#ef4444', label: 'Vulnerable' },
            { color: '#f97316', label: 'Affected' },
            { color: '#eab308', label: 'At risk' },
            { color: '#00c97a', label: 'Clean' },
          ].map(item => (
            <span key={item.label} style={{ display: 'flex', alignItems: 'center', gap: '5px' }}>
              <Circle size={9} fill={item.color} color={item.color} />
              {item.label}
            </span>
          ))}
        </div>
      </div>

      {/* ── Body ── */}
      <div style={{ flex: 1, overflow: 'hidden', display: 'flex', minHeight: 0 }}>

        {/* Graph canvas */}
        <div style={{
          flex: 1,
          background: 'var(--bg-code)',
          borderRight: '1px solid var(--border)',
          position: 'relative',
          overflow: 'hidden',
        }}>
          {isLoadingGraph ? (
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100%', gap: '10px', color: 'var(--text-muted)' }}>
              <Loader2 size={18} style={{ animation: 'spin 0.7s linear infinite' }} />
              Loading graph…
            </div>
          ) : (
            <GraphCanvas nodes={displayNodes} selectedNode={selectedNode} blastResult={blastResult} />
          )}
          <div style={{
            position: 'absolute', top: 12, left: 12,
            background: 'rgba(0,201,122,0.08)',
            border: '1px solid var(--bf-green-border)',
            borderRadius: '8px', padding: '6px 12px',
            fontSize: '11px', color: 'var(--bf-green)',
            fontFamily: 'var(--font-mono)',
          }}>
            {displayNodes.length} nodes · {Math.max(displayNodes.length - 1, 0)} edges
          </div>
        </div>

        {/* Right panel */}
        <div style={{
          width: '280px',
          flexShrink: 0,
          display: 'flex',
          flexDirection: 'column',
          padding: '16px',
          gap: '14px',
          overflowY: 'auto',
        }}>

          {/* Build graph section */}
          <div>
            <p style={{ fontSize: '11px', fontWeight: 600, letterSpacing: '0.07em', textTransform: 'uppercase', color: 'var(--text-muted)', marginBottom: '8px', fontFamily: 'var(--font-ui)' }}>
              Build Graph
            </p>
            <label
              style={{
                display: 'flex', alignItems: 'center', gap: '8px',
                padding: '8px 12px',
                background: 'var(--bg-input)',
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius-sm)',
                cursor: 'pointer',
                fontSize: '12px',
                color: iacFile ? 'var(--bf-green)' : 'var(--text-muted)',
                fontFamily: 'var(--font-mono)',
                marginBottom: '8px',
              }}
            >
              <Upload size={13} />
              {iacFile ? iacFile.name : 'Upload .tf file'}
              <input
                type="file"
                accept=".tf,.yaml,.yml,.json"
                style={{ display: 'none' }}
                onChange={e => setIacFile(e.target.files?.[0] || null)}
              />
            </label>
            <button
              id="graph-build-btn"
              onClick={handleBuildGraph}
              disabled={isBuilding}
              style={{
                display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '7px',
                padding: '8px',
                width: '100%',
                background: 'rgba(0,201,122,0.12)',
                color: 'var(--bf-green)',
                border: '1px solid var(--bf-green-border)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '12px', fontWeight: 600, fontFamily: 'var(--font-ui)',
                cursor: isBuilding ? 'not-allowed' : 'pointer',
                transition: 'all 0.15s ease',
              }}
            >
              {isBuilding
                ? <Loader2 size={13} style={{ animation: 'spin 0.7s linear infinite' }} />
                : <Network size={13} />}
              {isBuilding ? 'Building…' : 'Build Graph'}
            </button>
          </div>

          <div style={{ borderTop: '1px solid var(--border)', paddingTop: '14px' }} />

          {/* Node picker */}
          <div>
            <p style={{ fontSize: '11px', fontWeight: 600, letterSpacing: '0.07em', textTransform: 'uppercase', color: 'var(--text-muted)', marginBottom: '8px', fontFamily: 'var(--font-ui)' }}>
              Select Node
            </p>
            <select
              id="graph-node-picker"
              value={selectedNode}
              onChange={e => { setSelectedNode(e.target.value); setBlastResult(null); setNarrative(null) }}
              style={{
                width: '100%',
                background: 'var(--bg-input)',
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius-sm)',
                padding: '9px 12px',
                color: 'var(--text-primary)',
                fontFamily: 'var(--font-mono)',
                fontSize: '12.5px',
                outline: 'none',
                cursor: 'pointer',
              }}
            >
              {displayNodes.map(n => (
                <option key={n.id} value={n.id}>{n.label}</option>
              ))}
            </select>
          </div>

          {/* Blast radius button */}
          <button
            id="graph-blast-btn"
            onClick={handleBlastRadius}
            disabled={isBlasting || isSimulating}
            style={{
              display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '7px',
              padding: '9px',
              background: 'var(--bf-green)',
              color: '#000',
              border: 'none',
              borderRadius: 'var(--radius-sm)',
              fontSize: '13px', fontWeight: 600, fontFamily: 'var(--font-ui)',
              cursor: isBlasting ? 'not-allowed' : 'pointer',
              transition: 'background 0.15s ease',
            }}
          >
            {isBlasting
              ? <Loader2 size={14} style={{ animation: 'spin 0.7s linear infinite' }} />
              : <BarChart2 size={14} />}
            {isBlasting ? 'Calculating…' : 'Blast Radius'}
          </button>

          {/* Blast result */}
          {blastResult && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', animation: 'fadeIn 0.2s ease' }}>
              {[
                { label: 'Vulnerable', items: blastResult.red, color: '#ef4444' },
                { label: 'Affected', items: blastResult.orange, color: '#f97316' },
                { label: 'Reachable', items: blastResult.green, color: '#00c97a' },
              ].map(({ label, items, color }) => items.length > 0 && (
                <div key={label}>
                  <p style={{ fontSize: '10.5px', fontWeight: 600, color: 'var(--text-muted)', marginBottom: '4px', fontFamily: 'var(--font-ui)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{label}</p>
                  {items.map(item => (
                    <div key={item} style={{ display: 'flex', alignItems: 'center', gap: '6px', padding: '3px 0' }}>
                      <Circle size={7} fill={color} color={color} />
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: '11.5px', color: 'var(--text-primary)' }}>{item}</span>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          )}

          <div style={{ borderTop: '1px solid var(--border)', paddingTop: '14px' }}>
            {/* Simulate attack button */}
            <button
              id="graph-simulate-btn"
              onClick={handleSimulate}
              disabled={isSimulating || isBlasting}
              style={{
                display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '7px',
                padding: '9px',
                width: '100%',
                background: 'transparent',
                color: 'var(--sev-critical)',
                border: '1.5px solid rgba(239,68,68,0.30)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '13px', fontWeight: 600, fontFamily: 'var(--font-ui)',
                cursor: isSimulating ? 'not-allowed' : 'pointer',
                transition: 'all 0.15s ease',
              }}
            >
              {isSimulating
                ? <Loader2 size={14} style={{ animation: 'spin 0.7s linear infinite' }} />
                : <Zap size={14} />}
              {isSimulating ? 'Simulating…' : 'Simulate Attack'}
            </button>

            {/* Narrative */}
            {narrative && (
              <div style={{
                marginTop: '12px',
                padding: '12px',
                background: 'rgba(239,68,68,0.06)',
                border: '1px solid rgba(239,68,68,0.15)',
                borderRadius: '8px',
                fontSize: '12px',
                color: 'var(--text-secondary)',
                fontFamily: 'var(--font-mono)',
                lineHeight: 1.6,
                whiteSpace: 'pre-wrap',
                animation: 'fadeIn 0.2s ease',
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '5px', marginBottom: '8px', color: '#ef4444', fontWeight: 600 }}>
                  <AlertTriangle size={12} />
                  Attack Narrative
                </div>
                {narrative}
              </div>
            )}
          </div>

        </div>
      </div>
    </div>
  )
}
