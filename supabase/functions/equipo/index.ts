// Función "equipo": crea y administra las cuentas de NOVOTIC Rendiciones.
// Desplegar con "Verify JWT" desactivado: la sesión se valida aquí mismo.
import { createClient } from 'npm:@supabase/supabase-js@2'

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}
const responder = (cuerpo: unknown, status = 200) =>
  new Response(JSON.stringify(cuerpo), { status, headers: { ...cors, 'Content-Type': 'application/json' } })

function claveSecreta() {
  const nuevas = Deno.env.get('SUPABASE_SECRET_KEYS')
  return (nuevas && JSON.parse(nuevas)['default']) || Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!
}
function claveTemporal() {
  const letras = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789'
  const n = crypto.getRandomValues(new Uint32Array(12))
  return [...n].map((x) => letras[x % letras.length]).join('')
}
const rolValido = (r: unknown) => r === 'worker' || r === 'admin'

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors })
  try {
    const admin = createClient(Deno.env.get('SUPABASE_URL')!, claveSecreta(), {
      auth: { persistSession: false, autoRefreshToken: false },
    })
    const token = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '')
    const { data: sesion } = await admin.auth.getUser(token)
    if (!sesion?.user) return responder({ error: 'Vuelve a iniciar sesión.' }, 401)
    const { data: yo } = await admin.from('profiles')
      .select('id,company_id,manages_team,active').eq('id', sesion.user.id).maybeSingle()
    if (!yo?.manages_team || !yo.active) return responder({ error: 'No tienes permiso para administrar el equipo.' }, 403)

    const b = await req.json()

    if (b.accion === 'crear') {
      if (!rolValido(b.rol)) return responder({ error: 'Rol no válido.' }, 400)
      if (!Array.isArray(b.personas) || !b.personas.length || b.personas.length > 50) {
        return responder({ error: 'Agrega entre 1 y 50 personas.' }, 400)
      }
      const resultados = []
      for (const p of b.personas) {
        const nombre = String(p?.nombre || '').trim().slice(0, 120)
        const email = String(p?.email || '').trim().toLowerCase()
        if (!nombre || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          resultados.push({ nombre, email, error: 'Nombre o correo no válido.' }); continue
        }
        const clave = claveTemporal()
        const { data, error } = await admin.auth.admin.createUser({
          email, password: clave, email_confirm: true, user_metadata: { full_name: nombre, temporal: true },
        })
        if (error || !data.user) {
          resultados.push({ nombre, email, error: /already|exists/i.test(error?.message || '') ? 'Ese correo ya tiene cuenta.' : error?.message || 'No se pudo crear.' }); continue
        }
        const { error: e2 } = await admin.from('profiles').upsert({
          id: data.user.id, company_id: yo.company_id, full_name: nombre, email, role: b.rol, active: true, manages_team: false,
        })
        if (e2) {
          await admin.auth.admin.deleteUser(data.user.id)
          resultados.push({ nombre, email, error: e2.message }); continue
        }
        resultados.push({ nombre, email, clave })
      }
      return responder({ resultados })
    }

    // Las demás acciones son sobre otra persona de la misma empresa
    const { data: otro } = await admin.from('profiles').select('id,company_id,full_name,email').eq('id', String(b.id || '')).maybeSingle()
    if (!otro || otro.company_id !== yo.company_id) return responder({ error: 'Persona no encontrada.' }, 404)
    if (otro.id === yo.id) return responder({ error: 'No puedes cambiar tu propia cuenta desde aquí.' }, 400)

    if (b.accion === 'rol') {
      if (!rolValido(b.rol)) return responder({ error: 'Rol no válido.' }, 400)
      const { error } = await admin.from('profiles').update({ role: b.rol }).eq('id', otro.id)
      if (error) throw error
      return responder({ ok: true })
    }
    if (b.accion === 'activo') {
      const activo = b.activo === true
      const { error } = await admin.auth.admin.updateUserById(otro.id, { ban_duration: activo ? 'none' : '876000h' })
      if (error) throw error
      const { error: e2 } = await admin.from('profiles').update({ active: activo }).eq('id', otro.id)
      if (e2) throw e2
      return responder({ ok: true })
    }
    if (b.accion === 'clave') {
      const clave = claveTemporal()
      const { error } = await admin.auth.admin.updateUserById(otro.id, { password: clave, user_metadata: { temporal: true } })
      if (error) throw error
      return responder({ resultados: [{ nombre: otro.full_name, email: otro.email, clave }] })
    }
    return responder({ error: 'Acción no válida.' }, 400)
  } catch (e) {
    console.error(e)
    return responder({ error: 'Error interno: ' + ((e as Error)?.message || 'desconocido') }, 500)
  }
})
