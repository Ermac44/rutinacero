// Diagnóstico de correo (SPF, DKIM, DMARC, MX) con DNS sobre HTTPS público.
// Todo ocurre en el navegador del visitante: no hay servidor ni se guarda nada.
"use strict";

const RESOLVERS = [
  (n, t) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(n)}&type=${t}`,
  (n, t) => `https://dns.google/resolve?name=${encodeURIComponent(n)}&type=${t}`,
];

const SELECTORES = {
  google: ["google"],
  microsoft: ["selector1", "selector2"],
  zoho: ["zmail", "zoho"],
  otros: ["default", "dkim", "mail", "k1", "s1", "s2", "smtp", "mxvault"],
};

const PROVEEDORES = [
  { id: "google", nombre: "Google Workspace", mx: /google\.com\.?$|googlemail\.com\.?$/i, spf: "_spf.google.com" },
  { id: "microsoft", nombre: "Microsoft 365", mx: /protection\.outlook\.com\.?$/i, spf: "spf.protection.outlook.com" },
  { id: "zoho", nombre: "Zoho Mail", mx: /zoho\.(com|eu|in)\.?$/i, spf: "zoho" },
];

function limpiarDominio(texto) {
  let d = (texto || "").trim().toLowerCase();
  if (d.includes("@")) d = d.split("@").pop();
  d = d.replace(/^[a-z]+:\/\//, "").split(/[/?#:]/)[0].replace(/^www\./, "").replace(/\.$/, "");
  return /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d) ? d : null;
}

async function consultar(nombre, tipo) {
  let ultimoError;
  for (const url of RESOLVERS) {
    try {
      const r = await fetch(url(nombre, tipo), { headers: { accept: "application/dns-json" } });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      if (j.Status !== 0 && j.Status !== 3) throw new Error(`DNS ${j.Status}`);
      const lista = (j.Answer || []).filter((a) => a.type === (tipo === "TXT" ? 16 : 15));
      return Object.assign(lista, { noExiste: j.Status === 3 });
    } catch (e) {
      ultimoError = e;
    }
  }
  throw ultimoError;
}

class DominioInexistente extends Error {}

const textoTXT = (a) => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, "");

function escapar(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function revisarSPF(txts, proveedor) {
  const spf = txts.filter((t) => /^v=spf1(\s|$)/i.test(t));
  if (spf.length === 0) {
    return { estado: "mal", puntos: 0, titulo: "Lista de remitentes autorizados (SPF): no existe",
      texto: "Tu dominio no dice quién puede enviar correos en su nombre. Gmail y Yahoo desconfían de esos correos y suelen mandarlos a spam." };
  }
  if (spf.length > 1) {
    return { estado: "mal", puntos: 0, titulo: `Lista de remitentes autorizados (SPF): está duplicada`,
      texto: `Hay ${spf.length} listas y solo puede haber una. Con varias, los servidores de correo las ignoran todas. Hay que unirlas.`, valor: spf.join("  |  ") };
  }
  const v = spf[0];
  const consultas = (v.match(/\b(include|a|mx|ptr|exists|redirect)[:=]?/gi) || []).length;
  if (/[+?]all\b/i.test(v) || !/[-~]all\b/i.test(v) && !/redirect=/i.test(v)) {
    return { estado: "mal", puntos: 1, titulo: "Lista de remitentes autorizados (SPF): no protege",
      texto: "La lista existe, pero deja que cualquiera envíe correos con tu nombre. Hay que cerrarla.", valor: v };
  }
  if (consultas > 10) {
    return { estado: "aviso", puntos: 2, titulo: "Lista de remitentes autorizados (SPF): demasiado larga",
      texto: `Hace unas ${consultas} consultas y el máximo es 10. Algunos servidores la darán por inválida y tus correos pueden fallar.`, valor: v };
  }
  if (proveedor && !v.toLowerCase().includes(proveedor.spf)) {
    return { estado: "aviso", puntos: 2, titulo: `Lista de remitentes autorizados (SPF): falta ${proveedor.nombre}`,
      texto: `Tu correo está en ${proveedor.nombre}, pero la lista no lo autoriza. Tus propios correos pueden parecer falsos.`, valor: v };
  }
  return { estado: "ok", puntos: 3, titulo: "Lista de remitentes autorizados (SPF): correcta",
    texto: "Solo los servidores que tú autorizas pueden enviar correos con tu nombre.", valor: v };
}

function revisarDMARC(txts) {
  const d = txts.filter((t) => /^v=DMARC1/i.test(t));
  if (d.length === 0) {
    return { estado: "mal", puntos: 0, titulo: "Protección contra suplantación (DMARC): no existe",
      texto: "Cualquiera podría enviar correos haciéndose pasar por ti. Además, desde 2024 Gmail y Yahoo la exigen, y sin ella tus correos pierden confianza." };
  }
  const v = d[0];
  const p = (v.match(/\bp=(\w+)/i) || [])[1]?.toLowerCase();
  if (p === "none") {
    return { estado: "aviso", puntos: 2, titulo: "Protección contra suplantación (DMARC): en modo vigilancia",
      texto: "Detecta los correos falsos que usan tu nombre, pero todavía no los bloquea. Cumple lo que piden Gmail y Yahoo. Cuando todo esté en orden, conviene activar el bloqueo.", valor: v };
  }
  if (p === "quarantine" || p === "reject") {
    return { estado: "ok", puntos: 3, titulo: "Protección contra suplantación (DMARC): activa",
      texto: p === "reject" ? "Los correos falsos con tu nombre se rechazan." : "Los correos falsos con tu nombre se mandan a spam.", valor: v };
  }
  return { estado: "mal", puntos: 1, titulo: "Protección contra suplantación (DMARC): mal escrita",
    texto: "Existe, pero tiene un error y los servidores de correo la ignoran.", valor: v };
}

async function revisarDKIM(dominio, proveedor) {
  const lista = [...new Set([...(proveedor ? SELECTORES[proveedor.id] : []), ...Object.values(SELECTORES).flat()])];
  const hallados = [];
  await Promise.all(lista.map(async (s) => {
    try {
      const r = await consultar(`${s}._domainkey.${dominio}`, "TXT");
      if (r.map(textoTXT).some((t) => /(^|;)\s*p=[A-Za-z0-9+/]{40,}/.test(t) || /v=DKIM1/i.test(t))) hallados.push(s);
    } catch { /* se ignora: selector no disponible */ }
  }));
  if (hallados.length) {
    return { estado: "ok", puntos: 3, titulo: "Firma digital (DKIM): activa",
      texto: "Tus correos llevan una firma que demuestra que son tuyos y que nadie los modificó en el camino." };
  }
  return { estado: "aviso", puntos: 0, titulo: "Firma digital (DKIM): no la encontramos",
    texto: proveedor
      ? `No encontramos la firma de ${proveedor.nombre} donde suele estar. Si la activaste con otro nombre, está bien; si no, conviene activarla: sin firma, Gmail y Outlook confían mucho menos en tus correos.`
      : "No está donde suele estar. Puede existir con otro nombre: en un diagnóstico completo lo revisamos con tu proveedor de correo." };
}

async function diagnosticar(dominio) {
  const [mx, txt, dmarc] = await Promise.all([
    consultar(dominio, "MX"), consultar(dominio, "TXT"), consultar(`_dmarc.${dominio}`, "TXT"),
  ]);
  if (mx.noExiste && txt.noExiste) throw new DominioInexistente(dominio);
  const hosts = mx.map((a) => a.data.split(/\s+/).pop());
  const proveedor = PROVEEDORES.find((p) => hosts.some((h) => p.mx.test(h)));
  const r = [];
  r.push(hosts.length
    ? { estado: "ok", puntos: 1, titulo: "Recepción de correos (MX): funciona",
        texto: proveedor ? `Tu correo está en ${proveedor.nombre}.` : "Tu dominio puede recibir correos." }
    : { estado: "aviso", puntos: 0, titulo: "Recepción de correos (MX): no está configurada",
        texto: "Este dominio no recibe correos. Si tampoco envías desde él, conviene bloquearlo para que nadie lo use para suplantarte." });
  r.push(revisarSPF(txt.map(textoTXT), proveedor));
  r.push(await revisarDKIM(dominio, proveedor));
  r.push(revisarDMARC(dmarc.map(textoTXT)));
  return { dominio, proveedor, revisiones: r, puntos: r.reduce((s, x) => s + x.puntos, 0) };
}

function pintar(res) {
  const iconos = { ok: "✔", aviso: "!", mal: "✖" };
  const bien = res.puntos >= 9;
  const resumen = bien ? "Tu correo está bien configurado." : res.puntos >= 5 ? "Hay detalles que pueden mandar tus correos a spam." : "Es muy probable que tus correos estén cayendo en spam.";
  const asunto = encodeURIComponent(`Diagnóstico de correo de ${res.dominio}`);
  return `
    <div class="calificacion"><span class="nota-grande">${res.puntos}/10</span><div><b>${escapar(res.dominio)}</b><br>${resumen}</div></div>
    ${res.revisiones.map((x) => `
      <div class="chequeo ${x.estado}">
        <h4>${iconos[x.estado]} ${escapar(x.titulo)}</h4>
        <p>${escapar(x.texto)}</p>
        ${x.valor ? `<details class="tecnico"><summary>Ver el registro técnico</summary><code>${escapar(x.valor)}</code></details>` : ""}
      </div>`).join("")}
    <div class="cta-resultado">
      ${bien
        ? "<b>¡Bien hecho!</b> Si aun así tus correos caen en spam, puede ser el contenido o la reputación del dominio: escríbenos y lo revisamos."
        : `<b>Lo dejamos en orden por 35 a 60 USD</b>, en 1 o 2 días y sin pedirte contraseñas: te damos los registros exactos y comprobamos el resultado.<br><br>
           <a class="boton" href="mailto:hola@rutinacero.net?subject=${asunto}">Quiero que lo arreglen</a>`}
    </div>`;
}

if (typeof document !== "undefined") document.getElementById("form-diagnostico")?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const salida = document.getElementById("resultado");
  const boton = ev.target.querySelector("button");
  const dominio = limpiarDominio(document.getElementById("dominio").value);
  if (!dominio) {
    salida.innerHTML = '<p class="error">Escribe un dominio válido, por ejemplo: miempresa.com</p>';
    return;
  }
  boton.disabled = true;
  salida.innerHTML = `<p>Revisando <b>${escapar(dominio)}</b>…</p>`;
  try {
    salida.innerHTML = pintar(await diagnosticar(dominio));
  } catch (e) {
    salida.innerHTML = e instanceof DominioInexistente
      ? `<p class="error">El dominio ${escapar(dominio)} no existe. Revisa que esté bien escrito.</p>`
      : '<p class="error">No pudimos hacer la revisión en este momento. Inténtalo de nuevo en un minuto.</p>';
  } finally {
    boton.disabled = false;
  }
});

if (typeof module !== "undefined") module.exports = { limpiarDominio, revisarSPF, revisarDMARC };
