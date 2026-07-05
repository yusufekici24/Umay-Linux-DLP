import { useEffect, useRef } from 'react'

// Canlı "tehdit izleme ağı": sürüklenen düğümler + yakın düğümler arası bağlantı
// çizgileri. Bir DLP/güvenlik ürünü için karakteristik arka plan. Cursor'a hafif
// parallax tepki verir. prefers-reduced-motion açıksa statik tek kare çizer.
export default function LoginBackground() {
  const canvasRef = useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const dpr = Math.min(window.devicePixelRatio || 1, 2)

    let width = 0
    let height = 0
    const mouse = { x: -9999, y: -9999 }

    type Node = { x: number; y: number; vx: number; vy: number; r: number; pulse: number }
    let nodes: Node[] = []

    function resize() {
      width = canvas!.clientWidth
      height = canvas!.clientHeight
      canvas!.width = width * dpr
      canvas!.height = height * dpr
      ctx!.setTransform(dpr, 0, 0, dpr, 0, 0)

      // Yoğunluğu alana göre ölçekle (mobil ↔ geniş ekran).
      const count = Math.min(90, Math.max(32, Math.floor((width * height) / 20000)))
      nodes = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.25,
        vy: (Math.random() - 0.5) * 0.25,
        r: Math.random() * 1.6 + 0.6,
        pulse: Math.random() * Math.PI * 2,
      }))
    }

    const LINK_DIST = 130

    function step() {
      ctx!.clearRect(0, 0, width, height)

      for (const n of nodes) {
        n.x += n.vx
        n.y += n.vy
        if (n.x < 0 || n.x > width) n.vx *= -1
        if (n.y < 0 || n.y > height) n.vy *= -1

        // Cursor itmesi — imlecin yakınındaki düğümler hafifçe uzaklaşır.
        const dx = n.x - mouse.x
        const dy = n.y - mouse.y
        const md = Math.hypot(dx, dy)
        if (md < 120 && md > 0) {
          n.x += (dx / md) * 0.6
          n.y += (dy / md) * 0.6
        }
      }

      // Bağlantı çizgileri: yakın düğüm çiftleri arası, mesafeye göre solan.
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i]
          const b = nodes[j]
          const dist = Math.hypot(a.x - b.x, a.y - b.y)
          if (dist < LINK_DIST) {
            const alpha = (1 - dist / LINK_DIST) * 0.35
            ctx!.strokeStyle = `rgba(56, 189, 248, ${alpha})`
            ctx!.lineWidth = 0.6
            ctx!.beginPath()
            ctx!.moveTo(a.x, a.y)
            ctx!.lineTo(b.x, b.y)
            ctx!.stroke()
          }
        }
      }

      // Düğümler — nabız gibi hafif parlayan noktalar.
      for (const n of nodes) {
        n.pulse += 0.02
        const glow = 0.5 + Math.sin(n.pulse) * 0.3
        ctx!.fillStyle = `rgba(96, 165, 250, ${glow})`
        ctx!.shadowColor = 'rgba(59, 130, 246, 0.9)'
        ctx!.shadowBlur = 6
        ctx!.beginPath()
        ctx!.arc(n.x, n.y, n.r, 0, Math.PI * 2)
        ctx!.fill()
      }
      ctx!.shadowBlur = 0

      if (!reduce) raf = requestAnimationFrame(step)
    }

    let raf = 0
    resize()
    step()

    function onMove(e: MouseEvent) {
      const rect = canvas!.getBoundingClientRect()
      mouse.x = e.clientX - rect.left
      mouse.y = e.clientY - rect.top
    }
    function onLeave() {
      mouse.x = -9999
      mouse.y = -9999
    }

    window.addEventListener('resize', resize)
    window.addEventListener('mousemove', onMove)
    window.addEventListener('mouseout', onLeave)

    return () => {
      cancelAnimationFrame(raf)
      window.removeEventListener('resize', resize)
      window.removeEventListener('mousemove', onMove)
      window.removeEventListener('mouseout', onLeave)
    }
  }, [])

  return <canvas ref={canvasRef} className="absolute inset-0 w-full h-full" aria-hidden="true" />
}
