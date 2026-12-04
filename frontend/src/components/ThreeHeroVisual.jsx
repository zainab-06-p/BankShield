import { useEffect, useRef } from 'react'

const gridAxis = [-1.5, -0.5, 0.5, 1.5]
const cubes = gridAxis.flatMap((x, xi) => gridAxis.flatMap((y, yi) => gridAxis.map((z) => {
  const glassFacePatch = z === 1.5 && (xi === 1 || xi === 2) && (yi === 1 || yi === 2)
  return [x, y, z, glassFacePatch ? 'glass' : 'dark']
})))

const stages = [
  ['STAGE 1: INTAKE & STREAMING', 'Chunks 150MB APKs to disk & generates SHA-256'],
  ['STAGE 2: VALIDATION & CACHE', 'ZIP integrity & instant Mongo SHA-256 cache match'],
  ['STAGE 3: CELERY DISPATCH', 'Redis job queue & real-time stage progress polling'],
  ['STAGE 4: STATIC DECOMPILATION', 'Apktool (smali/res) + JADX (Java source) parsing'],
  ['STAGE 5: PERMISSION TIERS', 'Flags CRITICAL (SMS/Accessibility) & HIGH risks'],
  ['STAGE 6: CERT & STRING SCORES', 'Scans hardcoded C2 IPs, OTP patterns & debug certs'],
  ['STAGE 7: DIGITAL TWIN (L1-L5)', 'Diffs suspicious APK vs official 11 PSB registry'],
  ['STAGE 8: LIGHTGBM ML (95%+)', '22 numeric features evaluated via LightGBM model'],
  ['STAGE 9: VIRUSTOTAL & VERDICT', 'Multi-engine lookup & weighted final risk verdict'],
]

const createBeveledBoxGeometry = (THREE, size) => {
  const bevel = 0.035
  const half = (size - bevel * 2) / 2
  const corner = 0.055
  const shape = new THREE.Shape()
  shape.moveTo(-half + corner, -half)
  shape.lineTo(half - corner, -half)
  shape.quadraticCurveTo(half, -half, half, -half + corner)
  shape.lineTo(half, half - corner)
  shape.quadraticCurveTo(half, half, half - corner, half)
  shape.lineTo(-half + corner, half)
  shape.quadraticCurveTo(-half, half, -half, half - corner)
  shape.lineTo(-half, -half + corner)
  shape.quadraticCurveTo(-half, -half, -half + corner, -half)

  const geometry = new THREE.ExtrudeGeometry(shape, {
    depth: size - bevel * 2,
    bevelEnabled: true,
    bevelSegments: 3,
    bevelSize: bevel,
    bevelThickness: bevel,
    curveSegments: 6,
  })
  geometry.translate(0, 0, -size / 2 + bevel)
  return geometry
}

const createStudioEnvironment = (THREE) => {
  const faces = Array.from({ length: 6 }, (_, index) => {
    const canvas = document.createElement('canvas')
    canvas.width = 256
    canvas.height = 256
    const context = canvas.getContext('2d')
    context.fillStyle = '#141a24'
    context.fillRect(0, 0, 256, 256)

    const glow = context.createRadialGradient(128, 126, 12, 128, 126, 170)
    glow.addColorStop(0, 'rgba(130, 155, 190, 0.34)')
    glow.addColorStop(1, 'rgba(12, 17, 25, 0)')
    context.fillStyle = glow
    context.fillRect(0, 0, 256, 256)

    const softboxX = index % 2 === 0 ? 45 : 166
    const softboxY = index < 3 ? 32 : 158
    context.shadowColor = 'rgba(205, 224, 255, 0.7)'
    context.shadowBlur = 22
    context.fillStyle = 'rgba(205, 224, 255, 0.72)'
    context.fillRect(softboxX, softboxY, 42, 92)
    context.shadowBlur = 0
    context.fillStyle = 'rgba(255, 255, 255, 0.45)'
    context.fillRect(softboxX + 4, softboxY + 4, 34, 84)
    return canvas
  })
  const environment = new THREE.CubeTexture(faces)
  environment.mapping = THREE.CubeReflectionMapping
  environment.needsUpdate = true
  return environment
}

export default function ThreeHeroVisual() {
  const hostRef = useRef(null)
  const visualRef = useRef(null)

  useEffect(() => {
    let stopped = false
    let cleanupScene
    let timer

    const initialize = () => {
      const THREE = window.THREE
      const host = hostRef.current
      const visual = visualRef.current
      if (stopped || !host || !visual) return
      if (!THREE) {
        timer = window.setTimeout(initialize, 80)
        return
      }

      const width = host.clientWidth || 600
      const height = host.clientHeight || 520
      const scene = new THREE.Scene()
      const camera = new THREE.PerspectiveCamera(40, width / height, 0.1, 1000)
      camera.position.set(0, 0, 10.5)
      const renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'high-performance' })
      renderer.setSize(width, height)
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
      renderer.shadowMap.enabled = true
      renderer.shadowMap.type = THREE.PCFSoftShadowMap
      if ('toneMapping' in renderer && THREE.ACESFilmicToneMapping !== undefined) {
        renderer.toneMapping = THREE.ACESFilmicToneMapping
        renderer.toneMappingExposure = 1.12
      }
      if ('outputColorSpace' in renderer && THREE.SRGBColorSpace !== undefined) renderer.outputColorSpace = THREE.SRGBColorSpace
      host.appendChild(renderer.domElement)

      const environment = createStudioEnvironment(THREE)
      scene.environment = environment
      const ambient = new THREE.AmbientLight(0xffffff, 0.38)
      scene.add(ambient)
      const mainLight = new THREE.DirectionalLight(0xffffff, 2.2)
      mainLight.position.set(6, 8, 7)
      mainLight.castShadow = true
      scene.add(mainLight)
      const blueRim = new THREE.DirectionalLight(0x8bbcff, 1.6)
      blueRim.position.set(-6, 3, -2)
      scene.add(blueRim)
      const fillLight = new THREE.DirectionalLight(0xc7d7ee, 0.85)
      fillLight.position.set(-3, -5, 6)
      scene.add(fillLight)

      const materials = {
        dark: new THREE.MeshStandardMaterial({ color: 0x151b24, metalness: 0.78, roughness: 0.24, envMapIntensity: 1.8 }),
        glass: new THREE.MeshPhysicalMaterial({ color: 0x64758d, transparent: true, opacity: 0.78, roughness: 0.12, metalness: 0.06, transmission: 0.82, ior: 1.48, clearcoat: 1, clearcoatRoughness: 0.08, envMapIntensity: 1.6 }),
        accent: new THREE.MeshStandardMaterial({ color: 0x293548, metalness: 0.72, roughness: 0.27, envMapIntensity: 1.5 }),
      }
      const cubeGeometry = createBeveledBoxGeometry(THREE, 0.74)
      const group = new THREE.Group()
      group.rotation.set(0.42, -0.55, 0)
      scene.add(group)

      const subCubes = []
      cubes.forEach(([x, y, z, type], index) => {
        const mesh = new THREE.Mesh(cubeGeometry, type === 'glass' ? materials.glass : materials.dark)
        const initial = new THREE.Vector3(x * 0.78, y * 0.78, z * 0.78)
        mesh.position.copy(initial)
        const direction = initial.clone().normalize()
        if (direction.length() === 0) direction.set(1, 1, 1).normalize()
        const arrow = new THREE.ArrowHelper(direction.clone().negate(), new THREE.Vector3(0, 0, 0), 0.8, 0x3b82f6, 0.25, 0.15)
        arrow.visible = false
        mesh.add(arrow)
        mesh.userData = { initialPos: initial, explodeDir: direction, arrow, index }
        group.add(mesh)
        subCubes.push(mesh)
      })

      const ring = new THREE.Mesh(new THREE.TorusGeometry(0.38, 0.05, 16, 100), materials.accent)
      ring.position.set(-0.6, 2.5, 0.2)
      ring.rotation.x = Math.PI / 2.5
      scene.add(ring)
      const coneGeometry = new THREE.ConeGeometry(0.2, 0.5, 32)
      const coneOne = new THREE.Mesh(coneGeometry, materials.accent)
      coneOne.position.set(-2.8, -0.6, 0.5)
      coneOne.rotation.z = Math.PI / 3
      scene.add(coneOne)
      const coneTwo = new THREE.Mesh(coneGeometry, materials.accent)
      coneTwo.position.set(2.7, 0.4, -0.5)
      coneTwo.rotation.z = -Math.PI / 3
      scene.add(coneTwo)

      const svg = visual.querySelector('.connector-svg')
      const leftCard = visual.querySelector('.code-left')
      const rightCard = visual.querySelector('.code-right')
      const project = (point) => {
        const p = point.clone().project(camera)
        return { x: (p.x * 0.5 + 0.5) * host.clientWidth, y: (-p.y * 0.5 + 0.5) * host.clientHeight }
      }
      const updateLines = () => {
        if (!svg || !leftCard || !rightCard || exploded > 0.25) {
          if (svg) svg.innerHTML = ''
          return
        }
        const hostRect = host.getBoundingClientRect()
        const leftRect = leftCard.getBoundingClientRect()
        const rightRect = rightCard.getBoundingClientRect()
        const a = project(subCubes[9].getWorldPosition(new THREE.Vector3()))
        const b = project(subCubes[11].getWorldPosition(new THREE.Vector3()))
        const lx = leftRect.right - hostRect.left
        const ly = leftRect.top + leftRect.height / 2 - hostRect.top
        const rx = rightRect.left - hostRect.left
        const ry = rightRect.top + rightRect.height * 0.4 - hostRect.top
        svg.innerHTML = `<path d="M ${lx} ${ly} C ${lx + 36} ${ly}, ${a.x - 36} ${a.y}, ${a.x} ${a.y}"/><circle cx="${lx}" cy="${ly}" r="3"/><circle cx="${a.x}" cy="${a.y}" r="3.5"/><path d="M ${rx} ${ry} C ${rx - 36} ${ry}, ${b.x + 36} ${b.y}, ${b.x} ${b.y}"/><circle cx="${rx}" cy="${ry}" r="3"/><circle cx="${b.x}" cy="${b.y}" r="3.5"/>`
      }

      let dragging = false
      let previous = { x: 0, y: 0 }
      let rotationOffset = { x: 0, y: 0 }
      let exploded = 0
      let targetExplode = 0
      let pinchStart = null
      const down = (event) => { dragging = true; previous = { x: event.clientX, y: event.clientY }; host.classList.add('is-dragging'); host.setPointerCapture?.(event.pointerId) }
      const move = (event) => {
        if (!dragging) return
        rotationOffset.y += (event.clientX - previous.x) * 0.005
        rotationOffset.x += (event.clientY - previous.y) * 0.005
        previous = { x: event.clientX, y: event.clientY }
      }
      const up = () => { dragging = false; host.classList.remove('is-dragging') }
      const wheel = (event) => {
        event.preventDefault()
        targetExplode = THREE.MathUtils.clamp(targetExplode - event.deltaY * 0.003, 0, 1.6)
      }
      const touchStart = (event) => {
        if (event.touches.length === 2) pinchStart = Math.hypot(event.touches[0].pageX - event.touches[1].pageX, event.touches[0].pageY - event.touches[1].pageY)
      }
      const touchMove = (event) => {
        if (event.touches.length !== 2 || pinchStart === null) return
        event.preventDefault()
        const distance = Math.hypot(event.touches[0].pageX - event.touches[1].pageX, event.touches[0].pageY - event.touches[1].pageY)
        targetExplode = THREE.MathUtils.clamp(targetExplode + (distance - pinchStart) * 0.005, 0, 1.6)
        pinchStart = distance
      }
      const touchEnd = () => { pinchStart = null }
      host.addEventListener('pointerdown', down)
      host.addEventListener('pointermove', move)
      host.addEventListener('pointerup', up)
      host.addEventListener('pointercancel', up)
      host.addEventListener('wheel', wheel, { passive: false })
      host.addEventListener('touchstart', touchStart, { passive: true })
      host.addEventListener('touchmove', touchMove, { passive: false })
      host.addEventListener('touchend', touchEnd)

      const resize = new ResizeObserver(() => {
        const w = host.clientWidth
        const h = host.clientHeight
        if (!w || !h) return
        camera.aspect = w / h
        camera.updateProjectionMatrix()
        renderer.setSize(w, h)
        updateLines()
      })
      resize.observe(host)
      const clock = new THREE.Clock()
      let frame
      const animate = () => {
        frame = requestAnimationFrame(animate)
        const t = clock.getElapsedTime()
        exploded += (targetExplode - exploded) * 0.08
        group.rotation.y = -0.55 + rotationOffset.y + Math.sin(Date.now() * 0.0005) * 0.1 * (1 - exploded)
        group.rotation.x = 0.42 + rotationOffset.x + Math.cos(Date.now() * 0.0005) * 0.05 * (1 - exploded)
        group.position.y = Math.sin(t * 1.1) * 0.1
        ring.rotation.z += 0.003
        subCubes.forEach((cube) => {
          const distance = exploded * 1.75
          cube.position.copy(cube.userData.initialPos).addScaledVector(cube.userData.explodeDir, distance)
          cube.userData.arrow.visible = exploded > 0.4 && cube.userData.index % 7 === 0
        })
        visual.classList.toggle('is-expanded', exploded > 0.25)
        visual.classList.toggle('is-fully-expanded', exploded > 0.4)
        renderer.render(scene, camera)
        updateLines()
      }
      animate()

      cleanupScene = () => {
        cancelAnimationFrame(frame)
        resize.disconnect()
        host.removeEventListener('pointerdown', down)
        host.removeEventListener('pointermove', move)
        host.removeEventListener('pointerup', up)
        host.removeEventListener('pointercancel', up)
        host.removeEventListener('wheel', wheel)
        host.removeEventListener('touchstart', touchStart)
        host.removeEventListener('touchmove', touchMove)
        host.removeEventListener('touchend', touchEnd)
        const disposedGeometries = new Set()
        group.traverse((node) => {
          if (node.geometry && !disposedGeometries.has(node.geometry)) {
            disposedGeometries.add(node.geometry)
            node.geometry.dispose()
          }
        })
        environment.dispose()
        ring.geometry.dispose()
        coneGeometry.dispose()
        Object.values(materials).forEach((material) => material.dispose())
        renderer.dispose()
        renderer.domElement.remove()
      }
    }

    initialize()
    return () => { stopped = true; window.clearTimeout(timer); cleanupScene?.() }
  }, [])

  return <div className="hero-visual" ref={visualRef} aria-label="Interactive 3D BankShield threat analysis visualization. Drag to rotate, scroll or pinch to expand the analysis stages.">
    <div className="hero-canvas" ref={hostRef} />
    <svg className="connector-svg" aria-hidden="true" />
    <div className="cube-callout cube-callout-blue code-left"><div className="cube-callout-title"><svg className="callout-search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></svg>EXPLORE 9-STAGE PIPELINE</div><p>Pinch or scroll outwards on the 3D core to enlarge and reveal all 9 stages that construct our threat detection engine.</p></div>
    <div className="cube-callout cube-callout-green code-right"><div className="cube-callout-title"><svg className="callout-shield-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 2 3.4 5v6.7c0 4.5 3.1 8.5 8.6 10.3 5.5-1.8 8.6-5.8 8.6-10.3V5L12 2Z"/><path d="m8.5 12 2.3 2.3 4.8-5"/></svg>CORE PLATFORM CAPABILITY</div><p>Detects fake, tampered, and Trojan APKs targeting Indian Public Sector Banks before reaching end users.</p></div>
    {stages.map(([name, detail], i) => <div key={name} className={`hero-stage-badge hero-stage-${i + 1}`}><strong>{name}</strong><span>{detail}</span></div>)}
  </div>
}
