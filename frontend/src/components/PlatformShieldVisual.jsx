import { useEffect, useRef } from 'react'

const createStudioEnvironment = (THREE) => {
  const faces = Array.from({ length: 6 }, (_, index) => {
    const canvas = document.createElement('canvas')
    canvas.width = 256
    canvas.height = 256
    const context = canvas.getContext('2d')
    context.fillStyle = '#111722'
    context.fillRect(0, 0, 256, 256)

    const ambientGlow = context.createRadialGradient(128, 128, 8, 128, 128, 180)
    ambientGlow.addColorStop(0, 'rgba(140, 165, 198, 0.38)')
    ambientGlow.addColorStop(1, 'rgba(10, 14, 21, 0)')
    context.fillStyle = ambientGlow
    context.fillRect(0, 0, 256, 256)

    const softboxX = index % 2 === 0 ? 36 : 176
    const softboxY = index < 3 ? 28 : 154
    context.shadowColor = 'rgba(207, 225, 250, 0.75)'
    context.shadowBlur = 24
    context.fillStyle = 'rgba(207, 225, 250, 0.7)'
    context.fillRect(softboxX, softboxY, 38, 98)
    context.shadowBlur = 0
    context.fillStyle = 'rgba(255, 255, 255, 0.48)'
    context.fillRect(softboxX + 4, softboxY + 4, 30, 90)
    return canvas
  })
  const environment = new THREE.CubeTexture(faces)
  environment.mapping = THREE.CubeReflectionMapping
  environment.needsUpdate = true
  return environment
}

export default function PlatformShieldVisual() {
  const hostRef = useRef(null)

  useEffect(() => {
    let stopped = false
    let timer
    let cleanup

    const init = () => {
      const host = hostRef.current
      const THREE = window.THREE
      if (stopped || !host) return
      if (!THREE) {
        timer = window.setTimeout(init, 80)
        return
      }

      const scene = new THREE.Scene()
      const camera = new THREE.PerspectiveCamera(38, host.clientWidth / host.clientHeight, 0.1, 1000)
      camera.position.set(0, 0, 13.5)
      const renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'high-performance' })
      renderer.setSize(host.clientWidth, host.clientHeight)
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
      renderer.toneMapping = THREE.ACESFilmicToneMapping
      renderer.toneMappingExposure = 1.3
      if ('outputColorSpace' in renderer && THREE.SRGBColorSpace !== undefined) renderer.outputColorSpace = THREE.SRGBColorSpace
      host.appendChild(renderer.domElement)

      const environment = createStudioEnvironment(THREE)
      scene.environment = environment
      scene.add(new THREE.AmbientLight(0x64748b, 1.05))
      const keyLight = new THREE.DirectionalLight(0xffffff, 3.2)
      keyLight.position.set(10, 15, 12)
      scene.add(keyLight)
      const fillLight = new THREE.DirectionalLight(0x91a6c1, 2.0)
      fillLight.position.set(-10, -10, -5)
      scene.add(fillLight)
      const rimLight = new THREE.PointLight(0xb8d5ff, 5, 25)
      rimLight.position.set(0, 4, 6)
      scene.add(rimLight)

      const darkMetal = new THREE.MeshStandardMaterial({ color: 0x11151c, roughness: 0.23, metalness: 0.84, envMapIntensity: 1.7 })
      const slateMetal = new THREE.MeshStandardMaterial({ color: 0x28313e, roughness: 0.26, metalness: 0.72, envMapIntensity: 1.55 })
      const glassCore = new THREE.MeshPhysicalMaterial({ color: 0x788da4, metalness: 0.08, roughness: 0.1, transmission: 0.88, opacity: 0.85, transparent: true, ior: 1.5, clearcoat: 1, clearcoatRoughness: 0.08, envMapIntensity: 1.8 })
      const wire = new THREE.MeshBasicMaterial({ color: 0x475569, wireframe: true, transparent: true, opacity: 0.35 })
      const group = new THREE.Group()

      const coreGeometry = new THREE.OctahedronGeometry(1.6, 0)
      const shieldCore = new THREE.Mesh(coreGeometry, glassCore)
      group.add(shieldCore)
      const innerWire = new THREE.Mesh(coreGeometry, wire)
      innerWire.scale.setScalar(1.08)
      group.add(innerWire)

      const ring1 = new THREE.Mesh(new THREE.TorusGeometry(2.4, 0.045, 16, 100), darkMetal)
      ring1.rotation.x = Math.PI / 3
      group.add(ring1)
      const ring2 = new THREE.Mesh(new THREE.TorusGeometry(3.1, 0.055, 16, 100), slateMetal)
      ring2.rotation.set(-Math.PI / 6, Math.PI / 4, 0)
      group.add(ring2)
      const ring3 = new THREE.Mesh(new THREE.TorusGeometry(3.8, 0.035, 16, 100), darkMetal)
      ring3.rotation.z = Math.PI / 5
      group.add(ring3)

      const nodes = new THREE.Group()
      const cubeGeometry = new THREE.BoxGeometry(0.7, 0.7, 0.7)
      const primaryNode = new THREE.Mesh(cubeGeometry, glassCore)
      primaryNode.position.set(2.4, 1.8, 0.8)
      nodes.add(primaryNode)
      const coneNode = new THREE.Mesh(new THREE.ConeGeometry(0.45, 0.8, 16), darkMetal)
      coneNode.position.set(-2.6, -1.4, 0.5)
      coneNode.rotation.z = Math.PI / 4
      nodes.add(coneNode)
      const octaNode = new THREE.Mesh(new THREE.OctahedronGeometry(0.4), slateMetal)
      octaNode.position.set(-2, 2.2, -0.6)
      nodes.add(octaNode)
      const facetNode = new THREE.Mesh(cubeGeometry, darkMetal)
      facetNode.position.set(2.2, -2, -0.4)
      nodes.add(facetNode)
      group.add(nodes)
      scene.add(group)
      group.rotation.set(0.35, -0.45, 0)

      const svg = host.querySelector('.shield-connectors')
      const cardLeft = host.querySelector('.shield-card-left')
      const cardRight = host.querySelector('.shield-card-right')
      const project = (point) => {
        const p = point.clone().project(camera)
        return { x: (p.x * 0.5 + 0.5) * host.clientWidth, y: (-p.y * 0.5 + 0.5) * host.clientHeight }
      }
      const updateLines = () => {
        if (!svg || !cardLeft || !cardRight) return
        const corePosition = new THREE.Vector3()
        const nodePosition = new THREE.Vector3()
        shieldCore.getWorldPosition(corePosition)
        primaryNode.getWorldPosition(nodePosition)
        const a = project(corePosition)
        const b = project(nodePosition)
        const rect = host.getBoundingClientRect()
        const left = cardLeft.getBoundingClientRect()
        const right = cardRight.getBoundingClientRect()
        const lx = left.right - rect.left
        const ly = left.top + left.height * 0.5 - rect.top
        const rx = right.left - rect.left
        const ry = right.top + right.height * 0.5 - rect.top
        svg.innerHTML = `<path d="M ${lx} ${ly} L ${a.x} ${a.y}"/><circle cx="${lx}" cy="${ly}" r="3"/><circle cx="${a.x}" cy="${a.y}" r="3.5"/><path d="M ${rx} ${ry} L ${b.x} ${b.y}"/><circle cx="${rx}" cy="${ry}" r="3"/><circle cx="${b.x}" cy="${b.y}" r="3.5"/>`
      }

      let dragging = false
      let previous = { x: 0, y: 0 }
      const down = (event) => { dragging = true; previous = { x: event.clientX, y: event.clientY }; host.classList.add('is-dragging'); host.setPointerCapture?.(event.pointerId) }
      const move = (event) => {
        if (!dragging) return
        group.rotation.y += (event.clientX - previous.x) * 0.005
        group.rotation.x += (event.clientY - previous.y) * 0.005
        previous = { x: event.clientX, y: event.clientY }
      }
      const up = () => { dragging = false; host.classList.remove('is-dragging') }
      host.addEventListener('pointerdown', down)
      host.addEventListener('pointermove', move)
      host.addEventListener('pointerup', up)
      host.addEventListener('pointercancel', up)
      const resize = new ResizeObserver(() => {
        const width = host.clientWidth
        const height = host.clientHeight
        if (!width || !height) return
        camera.aspect = width / height
        camera.updateProjectionMatrix()
        renderer.setSize(width, height)
        updateLines()
      })
      resize.observe(host)

      const clock = new THREE.Clock()
      let frame
      const animate = () => {
        frame = requestAnimationFrame(animate)
        if (!dragging) {
          group.rotation.y += 0.002
          group.position.y = Math.sin(clock.getElapsedTime() * 1.1) * 0.1
        }
        ring1.rotation.z += 0.004
        ring2.rotation.z -= 0.003
        ring3.rotation.x += 0.005
        shieldCore.rotation.y += 0.006
        primaryNode.rotation.x += 0.01
        coneNode.rotation.y += 0.012
        renderer.render(scene, camera)
        updateLines()
      }
      animate()

      cleanup = () => {
        cancelAnimationFrame(frame)
        resize.disconnect()
        host.removeEventListener('pointerdown', down)
        host.removeEventListener('pointermove', move)
        host.removeEventListener('pointerup', up)
        host.removeEventListener('pointercancel', up)
        group.traverse((object) => object.geometry?.dispose())
        ;[darkMetal, slateMetal, glassCore, wire].forEach((material) => material.dispose())
        environment.dispose()
        renderer.dispose()
        renderer.domElement.remove()
      }
    }

    init()
    return () => { stopped = true; window.clearTimeout(timer); cleanup?.() }
  }, [])

  return <div className="platform-object shield-object" aria-label="Interactive animated 3D security shield lattice">
    <div className="shield-canvas" ref={hostRef}/>
    <svg className="shield-connectors" aria-hidden="true"/>
    <div className="shield-data-card shield-card-left"><div><i className="verified-dot"/>L1 CERTIFICATE MATCH</div><p>SHA-256: e3b0c44298fc1c...<br/><strong>Verified Official PSB Key</strong></p></div>
    <div className="shield-data-card shield-card-right"><div><i className="node-dot"/>L5 C2 SERVER DETECTED</div><p>IP: 185.220.101.5<br/><span>Flagged Trojan Endpoint</span></p></div>
  </div>
}
