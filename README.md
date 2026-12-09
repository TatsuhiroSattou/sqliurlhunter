# sqliurlhunter

Herramienta en Go para detectar candidatos a inyección SQL en parámetros de
URLs, pensada para trabajar sobre listas masivas de URLs (salida de `gau`,
`waybackurls`, `hakrawler`, etc). Hermana de `xssprobe`, mismo flujo de
trabajo y mismas flags base.

> **Uso autorizado únicamente.** Corre esto solo contra objetivos para los
> que tengas permiso explícito (tus propias apps, programas de bug bounty
> donde estés autorizado, entornos de laboratorio).

## Qué detecta

La herramienta prueba cada parámetro de cada URL con tres técnicas:

1. **Error-based**: inyecta payloads "ruidosos" (`'`, `"`, `' OR '1'='1`,
   etc.) y busca en la respuesta firmas de error conocidas de MySQL,
   PostgreSQL, MSSQL, Oracle, SQLite, ODBC/JDBC, o un HTTP 500 directo.
2. **Boolean-based (diferencial)**: compara la respuesta a un payload
   `' OR '1'='1` (verdadero) contra `' OR '1'='2` (falso) en el mismo
   parámetro. Si cambia el status o el tamaño de la respuesta difiere más
   de un 15%, lo marca como candidato.
   - *Limitación conocida*: si el valor original del parámetro ya hace que
     la condición sea verdadera por sí sola, ambos payloads pueden devolver
     lo mismo y la técnica no detecta nada (aunque el parámetro sí sea
     vulnerable). El error-based suele cubrir ese caso.
3. **Time-based blind, con confirmación en dos pasos**: mide un baseline
   (sin payload), luego inyecta un delay corto (`-time-short`, default 5s)
   y uno largo (`-time-long`, default 20s) usando `SLEEP()` (MySQL),
   `pg_sleep()` (PostgreSQL) y `WAITFOR DELAY` (MSSQL). Solo reporta el
   hallazgo si **ambos** delays retrasan la respuesta de forma proporcional
   al baseline — esto filtra falsos positivos por jitter de red o
   endpoints que ya son lentos de por sí.

## Compilar

```bash
go build -o sqliurlhunter sqliurlhunter.go
```

## Uso básico

```bash
./sqliurlhunter -l urls.txt -c 30 -t 10 -o hallazgos.txt
```

Ejemplo real de flujo con `waybackurls`:

```bash
cat dominio.com | waybackurls > urls.txt
./sqliurlhunter -l urls.txt -c 30 -t 10 -o hallazgos.txt
```

## Flags

| Flag | Default | Descripción |
|---|---|---|
| `-l` | *(requerido)* | Archivo con URLs, una por línea |
| `-c` | `20` | Concurrencia (goroutines en paralelo) |
| `-t` | `10` | Timeout por request en segundos (se ajusta solo si es menor que `time-long + 5`) |
| `-o` | `sqli_hallazgos.txt` | Archivo de salida |
| `-ua` | `Mozilla/5.0 (compatible; sqliurlhunter/1.0)` | User-Agent custom |
| `-delay-ms` | `150` | Pausa entre requests de una misma URL (ms), para no saturar el objetivo |
| `-time-short` | `5` | Segundos del delay corto para confirmar time-based |
| `-time-long` | `20` | Segundos del delay largo para confirmar time-based |
| `-no-time` | `false` | Desactiva por completo las pruebas time-based (útil si quieres un escaneo rápido solo error/boolean) |

## Formato de salida

Cada línea de hallazgo tiene esta forma, tanto en consola como en el
archivo de salida:

```
[método] url | param=parámetro | payload=payload usado | evidencia=qué se observó
```

Ejemplos reales (de las pruebas locales):

```
[error-based] http://127.0.0.1:5001/search?user=admin | param=user | payload=' | evidencia=HTTP status 500
[boolean-based] http://127.0.0.1:5002/product?id=1 | param=id | payload=' OR '1'='1 / ' OR '1'='2 | evidencia=diferencia de tamaño: TRUE=397 bytes FALSE=209 bytes
[time-based (MySQL)] http://127.0.0.1:5003/login?username=admin | param=username | payload=' AND SLEEP(5)-- -  /  ' AND SLEEP(20)-- - | evidencia=baseline=1ms  delay_corto(+5s)=5.002s  delay_largo(+20s)=20.002s
```

## Rendimiento / consideraciones

- El timeout efectivo del cliente HTTP se ajusta automáticamente para
  cubrir `-time-long + 5s`, si no las respuestas lentas se cortarían antes
  de poder medirse.
- Con `-time-short`/`-time-long` altos, cada parámetro realmente
  vulnerable a time-based puede tardar `time-short + time-long` segundos
  en confirmarse (en las pruebas: ~25s por parámetro). Si tienes muchas
  URLs, sube `-c` o baja los delays (ej. `-time-short 3 -time-long 10`)
  para un escaneo más rápido, a costa de algo de confiabilidad.
- `-no-time` es útil para una primera pasada rápida sobre listas enormes,
  y luego correr solo time-based sobre los parámetros que ya parecen
  interesantes.

## Validado contra

Se probó contra 5 endpoints locales (Flask + SQLite), uno por cada
escenario, incluyendo un control no vulnerable (query parametrizada):
detectó los 4 vulnerables (error-based MySQL, boolean-based, time-based
MySQL, error-based PostgreSQL) y no generó falsos positivos sobre el
control.
