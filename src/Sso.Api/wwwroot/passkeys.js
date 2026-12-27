// Une los formularios de passkeys con la API WebAuthn del navegador.
'use strict';

const compatible = !!window.PublicKeyCredential?.parseCreationOptionsFromJSON && !!PublicKeyCredential.parseRequestOptionsFromJSON;

async function enviar(formulario, accion, datos = {}) {
    const cuerpo = new FormData(formulario);
    for (const [clave, valor] of Object.entries(datos)) cuerpo.set(clave, valor);
    const respuesta = await fetch(`${location.pathname}?handler=${accion}`, { method: 'POST', body: cuerpo });
    if (!respuesta.ok) throw new Error(respuesta.status === 429 ? 'Demasiados intentos. Espera un minuto.' : 'No se ha podido completar la operación.');
    return respuesta.json();
}

async function ejecutar(formulario, preparar, completar, pedir) {
    const aviso = formulario.querySelector('[role=alert]');
    aviso.textContent = '';
    try {
        const inicio = await enviar(formulario, preparar);
        if (inicio.error) throw new Error(inicio.error);
        const credencial = await pedir(JSON.parse(inicio.opciones));
        const final = await enviar(formulario, completar, { Respuesta: JSON.stringify(credencial.toJSON()) });
        if (final.error) throw new Error(final.error);
        location.assign(final.destino);
    } catch (error) {
        aviso.textContent = error.name === 'NotAllowedError' ? 'Se ha cancelado o ha tardado demasiado.'
            : error.name === 'InvalidStateError' ? 'Este dispositivo ya está registrado.' : error.message;
    }
}

for (const formulario of document.querySelectorAll('form[data-passkey]')) {
    if (!compatible) {
        formulario.replaceWith(Object.assign(document.createElement('p'), { textContent: formulario.dataset.passkey === 'alta' ? 'Este navegador no admite passkeys.' : '' }));
        continue;
    }
    formulario.hidden = false;
    formulario.addEventListener('submit', evento => {
        evento.preventDefault();
        if (formulario.dataset.passkey === 'alta')
            ejecutar(formulario, 'Preparar', 'Registrar', o => navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(o) }));
        else
            ejecutar(formulario, 'PasskeyPreparar', 'Passkey', o => navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(o) }));
    });
}
