// Comodidades de las páginas. Sin JavaScript, todas siguen funcionando.
'use strict';

document.documentElement.classList.add('js'); // Se carga en la cabecera: así el menú del móvil no parpadea.

function boton(texto, clase) {
    return Object.assign(document.createElement('button'), { type: 'button', textContent: texto, className: clase });
}

document.addEventListener('DOMContentLoaded', () => {
    const abrir = document.querySelector('.abrir-menu');
    abrir?.addEventListener('click', () => {
        const abierto = abrir.closest('.lateral').classList.toggle('abierto');
        abrir.setAttribute('aria-expanded', abierto);
    });

    for (const origen of document.querySelectorAll('[data-copiar]')) {
        const copiar = boton('Copiar', 'sec');
        copiar.addEventListener('click', async () => {
            const lineas = origen.matches('ul') ? [...origen.children] : [origen];
            try {
                await navigator.clipboard.writeText(lineas.map(l => l.textContent.trim()).join('\n'));
                copiar.textContent = 'Copiado';
            } catch {
                copiar.textContent = 'Cópialo a mano';
            }
            setTimeout(() => copiar.textContent = 'Copiar', 2500);
        });
        origen.after(copiar);
    }

    for (const campo of document.querySelectorAll('input[type=password]')) {
        const etiqueta = campo.closest('label');
        const ver = boton('Mostrar', '');
        const poner = visible => {
            campo.type = visible ? 'text' : 'password';
            ver.textContent = visible ? 'Ocultar' : 'Mostrar';
            ver.setAttribute('aria-label', ver.textContent + ' la contraseña');
        };
        const grupo = Object.assign(document.createElement('div'), { className: 'clave' });
        etiqueta.before(grupo);
        grupo.append(etiqueta, ver);
        poner(false);
        ver.addEventListener('click', () => poner(campo.type === 'password'));
        campo.form.addEventListener('submit', () => poner(false)); // Para que el navegador no la recuerde como texto.
    }

    for (const tabla of document.querySelectorAll('.tabla table')) {
        const columnas = [...tabla.tHead.rows[0].cells].map(c => c.textContent);
        for (const fila of tabla.tBodies[0].rows) [...fila.cells].forEach((celda, i) => celda.dataset.columna = columnas[i]);
    }
});

document.addEventListener('submit', evento => {
    const pregunta = evento.submitter?.dataset.confirmar;
    if (pregunta && !confirm(pregunta)) evento.preventDefault();
});
