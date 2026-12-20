# DUMP-COLD-01-A: contratto del prototipo isolato 0.1.0

| Campo | Valore |
|---|---|
| Formato | `DUMP-COLD/1` |
| Decoder | `0.1.0` |
| Riferimento | `ASS DUMP-COLD-01-R1` con addendum approvato per patch A |
| Baseline | `DumpIT_LLM_2026-12-20_105547.txt` |
| SHA-256 baseline dump | `dc09f12a8c55233be2e8234ec47a797709820edaa4782ee28afe1b3a49307365` |
| Stato | Prototipo isolato implementato e misurato localmente |
| Qualificazione integrata | Non eseguita; programmata alla conclusione del blocco funzionale |
| Autenticità e fedeltà ai sorgenti | `UNVERIFIED` |
| Integrazione e distribuzione produttive | `NO-GO` |

## 1. Autorità e perimetro

Sono approvate per questo blocco le cinque scelte seguenti:

1. Unicode 15.1.0 resta il requisito. Il profilo esplicito documentato in sezione 7 è ammesso; un ripiegamento silenzioso a Unicode 15.0.0 è vietato.
2. Il manifest massimo è 67.108.864 byte (64 MiB), con fino a 200.000 record.
3. Il rapporto di espansione 1000:1 è rimosso. Restano limiti assoluti di output, memoria, CPU e tempo trascorso.
4. Il limite sperimentale dell'intero processo è 805.306.368 byte (768 MiB), applicato dal sistema operativo e soggetto a misura combinata.
5. La patch A comprende soltanto codec, decoder Python esterno, contratto e test isolati.

Sono esclusi Export, Import, Diff, UI, modifiche a READABLE o `exporter_gui.py`, restore su filesystem, uso produttivo, fedeltà indipendente ai sorgenti e acceptance del percorso Vibe Pro. Nessun file preesistente è modificato da questa patch.

## 2. Layout e numerazione

L'archivio è una sequenza di byte con regioni contigue:

```text
DUMP-COLD/1\n
header JSON + LF
istruzioni UTF-8
records della directory, uno per riga
pagine del manifest
payload Base85 wrapped
@DUMP-COLD-END\n
```

- Gli offset sono unsigned a 64 bit, assoluti e zero-based rispetto al primo byte dell'archivio.
- Le lunghezze sono byte, non caratteri. Ogni addizione è controllata contro overflow.
- `header_bytes` include magic, JSON header e LF.
- `instructions_offset = header_bytes`.
- `directory_offset = instructions_offset + instructions_bytes`.
- `manifest_offset = directory_offset + directory_bytes`.
- `payload_offset = manifest_offset + manifest_bytes`.
- `end_offset = payload_offset + payload_bytes`.
- `end_offset + 15` deve essere uguale alla dimensione fisica; il marcatore finale è di 15 byte.
- Dopo il marcatore sono vietati byte aggiuntivi.
- I record globali del manifest e le pagine sono numerati da zero. Gli ID dei record sono una numerazione separata, unsigned a 64 bit e univoca; l'encoder li assegna sequenzialmente da 1.
- Un archivio senza record ha `page_count`, `directory_bytes`, `manifest_bytes` e `payload_bytes` uguali a zero.
- File vuoti e archivi contenenti soltanto file vuoti sono ammessi: in tal caso il payload può essere zero anche con record presenti.

Il layout dell'encoder risolve iterativamente gli offset decimali fino a un punto fisso, con massimo 100 iterazioni e rifiuto in caso di mancata convergenza.

## 3. JSON canonico

Header, directory e manifest usano una sola rappresentazione canonica:

- Sono ammessi `null`, booleani, interi, stringhe, array e oggetti. Frazioni, esponenti, `NaN`, infiniti, `-0` e zeri iniziali sono rifiutati.
- Le stringhe sono NFC e UTF-8 stretto. Surrogate, categorie `Cc` e `Cf` sono rifiutati.
- I caratteri non ASCII sono emessi direttamente. Sono ammessi soltanto gli escape `\"` e `\\`.
- Le chiavi sono univoche e ordinate per punto di codice Unicode crescente.
- Non sono ammesse spaziatura, indentazione o chiavi duplicate.
- Ogni record fisico è JSON canonico seguito da un solo LF. La ri-serializzazione deve riprodurre esattamente i byte originali, LF escluso.

Gli schemi hanno chiavi esatte; campi mancanti o sconosciuti causano rifiuto.

### 3.1 Header

```text
format, decoder_min, header_bytes, instructions_offset, instructions_bytes,
directory_offset, directory_bytes, manifest_offset, manifest_bytes,
payload_offset, payload_bytes, page_count, record_count, file_count,
segment_count, limits, end_offset
```

`format` deve essere `DUMP-COLD/1`. `decoder_min` è una versione semantica `major.minor.patch` senza prefissi o suffissi. Deve valere `record_count = file_count + segment_count` e `page_count <= record_count`.

### 3.2 Directory

```text
page, offset, bytes, records, first_record, last_record, sha256
```

Ogni pagina è non vuota, al massimo secondo i limiti dichiarati, con record globali consecutivi. Le pagine sono contigue e coprono esattamente il manifest. `sha256` copre i byte fisici della pagina, LF inclusi. Ogni record della directory ocupa al massimo 1.024 byte inclusa LF.

### 3.3 Manifest

Record `segment`:

```text
type, id, offset, stored_bytes, encoded_bytes, compressed_bytes,
method, size, sha256
```

Record `file`:

```text
type, id, path, size, sha256, segments
```

Record `ref`:

```text
type, id, path, target, size, sha256
```

Un `file` vuoto ha `segments: []`, size zero e SHA-256 della sequenza vuota. Un `ref` deve puntare direttamente a un record `file` precedente, con size e SHA-256 uguali. Sono rifiutati `ref -> ref`, riferimenti in avanti, destinazioni mancanti e cicli.

Gli intervalli fisici dei segmenti, ordinati per offset, devono essere contigui, non sovrapposti e coprire esattamente la regione payload. Segmenti orfani sono strutturalmente ammessi e vengono decodificati da `verify`.

## 4. Limiti dichiarati nell'header

L'oggetto `limits` deve contenere esattamente queste chiavi. Un archivio può dichiarare valori positivi più restrittivi, mai superiori ai massimi. `base85_wrap` e `ref_depth` sono parametri fissi e devono mantenere il valore indicato.

| Chiave | Massimo |
|---|---:|
| `archive_bytes` | 536.870.912 |
| `header_bytes` | 16.384 |
| `instructions_bytes` | 65.536 |
| `directory_bytes` | 4.194.304 |
| `manifest_bytes` | 67.108.864 |
| `page_bytes` | 65.536 |
| `page_records` | 256 |
| `record_bytes` | 16.384 |
| `file_count` | 50.000 |
| `record_count` | 200.000 |
| `segments_per_file` | 128 |
| `segment_bytes` | 8.388.608 |
| `file_bytes` | 67.108.864 |
| `extract_bytes` | 67.108.864 |
| `segments_per_extract` | 128 |
| `verify_bytes` | 1.073.741.824 |
| `lzma2_dictionary_bytes` | 67.108.864 |
| `base85_wrap` | 1.024, fisso |
| `ref_depth` | 1, fisso |

## 5. Limiti dell'ambiente, non dichiarati dall'archivio

| Risorsa | Valore |
|---|---:|
| Stream compressi per segmento | 1 |
| Memoria LZMA `memlimit` | 268.435.456 byte |
| Decompressori concorrenti | 1 |
| Stima massima indice interno | 268.435.456 byte |
| Memoria intero processo | 805.306.368 byte |
| CPU per segmento | 10 s |
| CPU per `extract` | 60 s |
| CPU per `verify` | 600 s |
| Tempo trascorso per `extract` | 120 s |
| Tempo trascorso per `verify` | 1.200 s |

La stima dell'indice non sostituisce la misura RSS del processo. CPU, tempo trascorso e memoria di processo devono essere applicati da un supervisore esterno. Le API non avviano subprocess e non presumono che un supervisore sia presente: l'uso fuori dal perimetro supervisionato non è qualificato. Il limite CPU di 10 secondi per segmento richiede una supervisione capace di applicarlo al segmento; i comandi riferiti all'intera operazione riportati sotto non dimostrano quel singolo controllo.

Non esiste alcun limite basato sul rapporto tra output e input. La decompressione è incrementale e richiede al massimo `size + 1` byte per rilevare il superamento del limite assoluto.

## 6. Payload e metodi

### 6.1 Base85

- Alfabeto: `python-b85`, equivalente a `base64.b85encode`.
- Wrapping: 1.024 caratteri per riga, LF dopo ogni riga inclusa l'ultima.
- `stored_bytes = encoded_bytes + ceil(encoded_bytes / 1024)`.
- Quanta completi da 5 caratteri; quanto finale da 2, 3 o 4 caratteri. Lunghezza finale 1 è rifiutata.
- Alfabeto, wrapping e conteggi sono verificati prima della decodifica.
- Ogni quanto è ri-codificato e confrontato con i byte originali. Rappresentazioni non canoniche sono rifiutate.
- La lettura completa è incrementale; le ispezioni XZ usano letture casuali limitate ai quanta e alle righe necessari.

### 6.2 Metodi

| Metodo | Regole |
|---|---|
| `literal` | Byte originali; `compressed_bytes = size`. |
| `zlib` | Uno stream RFC 1950, livello encoder 9; dizionario preimpostato e code rifiutati. |
| `bzip2` | Uno stream BZip2, livello encoder 9; code e stream concatenati rifiutati. |
| `xz` | Profilo restrittivo in sezione 8; encoder LZMA2 preset 9 e CRC64. |

Per ogni segmento sono verificati `compressed_bytes`, `size` e SHA-256 del contenuto non compresso. Per ogni file sono verificati size aggregato e SHA-256 della concatenazione.

## 7. Profilo Unicode 15.1.0

Il profilo identificato è `15.1.0+cpython-15.0.0-normative-delta`.

- È accettato soltanto un runtime che dichiari esattamente Unicode 15.0.0. Ogni altro runtime è rifiutato.
- Il delta normativo 15.1 implementato contiene 627 caratteri: U+2FFC..U+2FFF categoria `So`, U+31EF categoria `So`, U+2EBF0..U+2EE5D categoria `Lo`.
- Per queste aggiunte NFC e full casefold sono identità. U+2EE5E..U+2EE5F restano non assegnati.
- Le aggiunte CaseFolding con status S per U+1FD3, U+1FE3 e U+FB05 non modificano il full casefold predefinito C+F.
- Il runtime verificato espone 1.530 mappature full casefold; `info` controlla questo invariante.
- La stabilità NFC dei caratteri già assegnati evita una ridefinizione delle normalizzazioni preesistenti.

Riferenti: [commit ICU 2e45e6e con delta dei dati Unicode](https://github.com/unicode-org/icu/commit/2e45e6e) e [Unicode stability policy](https://www.unicode.org/policies/stability_policy.html).

La chiave di identità resta:

```text
path_id = NFC(full_casefold(NFC(path)))
```

Sono rifiutati path assoluti, UNC, backslash, drive letter, caratteri Windows vietati (`:`, `*`, `?`, `"`, `<`, `>`, `|`) in qualsiasi componente inclusi alternate data streams NTFS, componenti vuoti, `.` e `..`, `Cc`, `Cf`, surrogate, UTF-8 non valido, path non NFC, nomi dispositivo Windows riservati e componenti con spazio o punto finale. Ogni collisione di `path_id` invalida l'archivio.

## 8. Profilo XZ obbligatorio

Prima della decompressione il decoder ispeziona il flusso compresso tramite letture Base85 casuali:

1. Stream header valido, flag riservati zero e soltanto CRC64.
2. Un solo blocco e un solo filtro LZMA2, senza BCJ, Delta o filtri aggiuntivi.
3. Varint canonici e senza overflow; CRC di stream header, block header, index e footer verificati.
4. Dizionario LZMA2 decodificato dal property byte e non superiore al limite declarato.
5. Size opzionali del blocco coerenti con index e metadati del segmento.
6. Un solo record nell'index; uncompressed size uguale a `size` del segmento.
7. Block padding da zero a tre byte, soltanto zero e nella posizione che precede il Check.
8. Footer negli ultimi 12 byte: stream padding e stream concatenati sono rifiutati.

La decompressione usa `lzma.FORMAT_XZ` con `memlimit` di 256 MiB. Il controllo CRC64 del contenuto è inoltre verificato da liblzma durante la decodifica.

## 9. Operazioni e ambit di verifica

| Operazione | Structural scope | Payload scope | Verification scope |
|---|---|---|---|
| `info` | `HEADER` | `NONE` | `NONE` |
| `pages` | `HEADER_AND_DIRECTORY` | `NONE` | `NONE` |
| `page` | `DIRECTORY_AND_PAGE` | `NONE` | `PAGE_ONLY` |
| `find` | `FULL` | `NONE` | `NONE` |
| `extract` | `FULL` | `SELECTIVE` | `SELECTIVE` |
| `verify` | `FULL` | `FULL` | `FULL` |

- `pages --offset N --limit M` pagina la directory con indice zero-based; M è tra 1 e 1.000.
- `find` valida tutte le pagine e i record, poi esegue una scansione lineare dei record logici. Non decodifica payload.
- `extract` valida tutta la struttura, decodifica soltanto i segmenti della destinazione e restituisce byte soltanto dopo size e SHA-256 del file.
- `verify` decodifica ogni segmento almeno una volta, include i byte logici dei `ref` e contabilizza separatamente le operazioni di decodifica e i segmenti univoci.
- `FULL` denota soltanto coerenza interna. `authenticity` e `source_fidelity` restano `UNVERIFIED` senza manifest esterno fidato e gate C.
- Le istruzioni sono UTF-8 informativo. Non sono mai valutate, eseguite o usate per permessi e fiducia.

API principali: `encode_cold`, `write_cold`, `info_cold`, `pages_cold`, `page_cold`, `find_cold`, `extract_cold`, `extract_with_report_cold`, `verify_cold`.

## 10. Determinismo dell'encoder

- Path ordinati per punto di codice; output indipendente dall'ordine del mapping.
- Deduplicazione soltanto dopo uguaglianza di size, SHA-256 e byte effettivi.
- Duplicate esatte rappresentate da `ref` diretto all'indietro.
- Compressione deterministica: zlib 9, BZip2 9, XZ LZMA2 preset 9 con CRC64.
- Due passate di compressione evitano di trattenere tutti i payload compressi durante `write_cold`.
- Base85 e offset sono ricalcolati e verificati durante la scrittura.

## 11. Dipendenze verificate

Runtime: nessuna dipendenza Python di terze parti.

| Componente | Versione verificata |
|---|---|
| CPython | 3.12.14, 64 bit |
| Database Unicode | 15.0.0 con delta 15.1 esplicito |
| zlib compile-time / runtime | 1.3.1 / 1.3.1 |
| liblzma / XZ Utils | 5.8.1 / 5.8.1 |
| libbzip2 | 1.0.8, 13-Jul-2019 |
| `prlimit` | util-linux 2.41.5 |
| `timeout` | GNU coreutils 9.7 |

Moduli standard usati: `argparse`, `array`, `base64`, `bz2`, `hashlib`, `io`, `json`, `lzma`, `re`, `struct`, `sys`, `unicodedata`, `zlib`, `typing`.

Test COLD: `unittest` standard. Il test multi-blocco usa il solo comando esterno `xz`, se disponibile. Il test del supervisore usa `prlimit` e `timeout`, se disponibili. Non è richiesto `pytest` per i test COLD.

## 12. Comandi del supervisore esterno

Eseguire dalla radice della copia di lavoro:

```bash
python -m dumpit_tool.cold_codec info archivio.cold
python -m dumpit_tool.cold_codec pages archivio.cold --offset 0 --limit 100
python -m dumpit_tool.cold_codec page archivio.cold 0
python -m dumpit_tool.cold_codec find archivio.cold percorso/logico.txt

prlimit --as=805306368 --cpu=60 timeout 120 \
  python -m dumpit_tool.cold_codec extract archivio.cold percorso/logico.txt

prlimit --as=805306368 --cpu=600 timeout 1200 \
  python -m dumpit_tool.cold_codec verify archivio.cold
```

`extract` scrive soltanto su stdout dopo il completamento delle verifiche. Eventuale redirezione su file è eseguita dalla shell, non dal decoder. Il decoder non scrive restore, non usa rete e non avvia processi figli.

Test locali:

```bash
python -m py_compile dumpit_tool/cold_codec.py tests/test_dump_cold_codec.py
python -m unittest -v tests.test_dump_cold_codec
```

## 13. Evidenze finali sul codice consegnato

| Prova | Esito |
|---|---|
| `unittest` COLD | 28 test, `OK` |
| Metodi | Andata e ritorno per `literal`, `zlib`, `bzip2`, `xz` |
| Casi negativi | JSON, Base85, path, ref, hash, overflow, XZ e stream non validi rifiutati |
| Espansione senza rapporto 1000:1 | 8 MiB accettati per zlib, BZip2 e XZ entro i limiti assoluti |
| Segmento `literal` 8 MiB | Estrazione SUPERATA con CPU OS 10 s; SHA-256 corrispondente |
| File 64 MiB, 128 segmenti | Estrazione e verifica SUPERATE; SHA-256 corrispondente |
| Campione 200.000 record | 50.000 file, 150.000 segmenti, 782 pagine; `find`, `extract` e `verify` SUPERATI sotto 768 MiB |
| Supervisori negativi | Memoria: codice 2; CPU: codice 137; tempo trascorso: codice 124; stdout zero |
| Integrità baseline | 25 / 25 hash OK |
| Suite READABLE esistente | NON ESEGUITA: `No module named pytest` |
| Fedeltà indipendente ai sorgenti | `UNVERIFIED` |

Misure combinate finali, processi separati e cache calda:

| Campione e operazione | RSS massimo | Tempo trascorso | CPU utente |
|---|---:|---:|---:|
| 200.000 record, `find` | 71,78 MiB | 13,885 s | 13,529 s |
| 200.000 record, `extract` | 72,09 MiB | 13,501 s | 13,206 s |
| 200.000 record, `verify` | 72,19 MiB | 14,457 s | 14,081 s |
| File 64 MiB, `extract` | 145,58 MiB | 35,061 s | 34,247 s |
| File 64 MiB, `verify` | 17,49 MiB | 34,179 s | 33,671 s |
| Segmento literal 8 MiB, `extract` | 33,41 MiB | 4,341 s | 4,191 s |

Il campione da 200.000 record ha manifest di 39.505.568 byte, directory di 138.001 byte e archivio di 40.094.468 byte. SHA-256 archivio: `7c2c94996f7419d5e6fc53f0e614b129c73b50e785ddfaec1814e594487c7fa0`.

Gli output integrali, i comandi, i report JSON e gli hash sono inclusi nella cartella `evidence` del pacchetto di consegna. Questi risultati sono evidenze locali e non costituiscono acceptance formale integrata.

## 14. Regressioni e fasi successive

Il confronto con la baseline non mostra modifiche ai 25 file preesistenti. La suite READABLE non è stata eseguita perché `pytest` non è installato e non sono stati installati pacchetti. Gate G resta quindi non chiuso.

La fase successiva prevista è la qualificazione conclusiva del blocco: verifiche integrate, suite di regressione con dipendenze disponibili, fedeltà indipendente ai sorgenti e acceptance del percorso reale Vibe Pro. Nessuna integrazione produttiva è autorizzata da questo documento.
