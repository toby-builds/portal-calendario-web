# Calendario web del portal (copia publica)

Copia del calendario web que se sirve en `portal.miemmanuel.com/calendario/`, con un cambio: el
formulario de evento ahora tiene **Aviso**, al crear y al editar.

- `index.html`, `app.css`: sin cambios de fondo (solo sube la version del script).
- `app.js`: el cambio del aviso.
- `nuevo.html`: la misma pagina apuntando a `nuevo-app.js`, para probar sin tocar la version publicada.

## Que cambia

1. Campo **Aviso** en el formulario, entre "Termina" y "Lugar": Sin aviso, 1, 5, 10, 15, 30 minutos,
   1 hora, 1 dia antes.
2. Se guarda en `reminderMinutes` (minutos antes; `-1` = sin aviso), el mismo campo que lee la app del
   telefono (`RemoteEvent.fromJson` -> `reminder1Minutes`), que es el que pinta la campanita y hace
   sonar la alarma.
3. Al editar un evento se lee el valor que ya tiene; si trae un valor que no esta en la lista se
   agrega como opcion para no perderlo.
4. Antes, al leer y al subir, `reminderMinutes || 15` convertia `-1` en 15: un evento "sin aviso"
   habria vuelto a sonar a los 15 minutos. Ahora se respeta el numero tal cual.

## Ojo con el cifrado

Los eventos del portal viajan cifrados (`enc`): el servidor guarda `reminder_minutes = 0` y el valor
real va dentro del bloque cifrado, que solo abre el telefono. Por eso el aviso no se puede comprobar
en la columna del servidor: se comprueba en la ida y vuelta (crear, recargar, editar).

Sin datos personales ni claves en este repositorio.
