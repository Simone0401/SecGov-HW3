# HW3 · Task 3 — Mapping alle librerie di attacco

Il Task 3 collega le vulnerabilità inventariate in ACME Retail a debolezze, pattern, tecniche e tattiche standard. La CVE identifica la vulnerabilità specifica, la CWE il tipo di debolezza e CAPEC il pattern. In ATT&CK, la tecnica descrive il comportamento e la tattica il suo obiettivo. Per ogni voce il risultato permette di risalire alle fonti, vedere i riferimenti candidati e capire perché è stata selezionata una tecnica o perché il mapping è rimasto aperto. [Consegna HW3, slide 8](3-multi-step-HW.pdf)

Il risultato copre **18 CVE distinte su 22 (81,8%)** e **20 associazioni host–CVE su 24 (83,3%)**. Le quattro CVE aperte conservano una motivazione nel CSV. Anche le due misconfigurazioni dello scenario hanno un'associazione, conteggiata a parte rispetto alla copertura CVE.

## Input e versioni

| Input | Contenuto usato |
| --- | --- |
| [Configurazione ACME v1.0](network.json) | Inventario di host, servizi, CVE e misconfigurazioni. Le regole firewall servono per verificare l'esposizione del servizio associato a ciascuna voce. |
| [Snapshot NVD API 2.0](data/task3/nvd_weaknesses.json) | Dati delle 22 CVE richieste con il parametro `cveIds` l'11 dicembre 2026 alle 15:44 UTC. L'estratto conserva ID, stato, ultima modifica, attribuzioni CWE e SHA-256 della risposta originale. |
| [MITRE CWE 5.0](https://cwe.mitre.org/data/) | Catalogo XML delle debolezze. Serve a verificare gli identificatori ricevuti da NVD o assegnati alle misconfigurazioni. |
| [MITRE CAPEC 3.9](https://capec.mitre.org/data/archive.html) | Catalogo XML dei pattern. I riferimenti `Related_Weaknesses` collegano le CWE ai pattern e i `Taxonomy_Mappings` forniscono i riferimenti ad ATT&CK. |
| [MITRE ATT&CK Enterprise v20.1](https://github.com/mitre-attack/attack-stix-data/blob/master/index.md) | Bundle STIX 2.1 per verificare tecniche, sottotecniche e procedure e ricavare le tattiche nell'ordine della matrice Enterprise. |
| [Revisione dello scenario](data/task3/mapping_review.json) | Decisioni motivate per ogni CVE e misconfigurazione. Il file contiene la tecnica selezionata, il tag STRIDE, l'eventuale requisito di esposizione e il riferimento alla procedura o al pattern quando applicabile. |

Il mapper fissa URL, nomi e SHA-256 dei tre cataloghi MITRE in `CATALOGUES`. Al momento dell'esecuzione verifica i file locali e può scaricare quelli mancanti. Lo snapshot NVD salvato nel repository permette di ripetere l'analisi anche se nel frattempo cambiano le attribuzioni delle CWE nell'API. [Mapper](script/mapper.py) · [Documentazione dell'API NVD](https://nvd.nist.gov/developers/vulnerabilities)

## Come viene prodotto il mapping

1. **Caricamento dell'inventario.** Il mapper riusa il loader del Task 1 e associa ogni CVE o misconfigurazione al servizio indicato per l'host. Produce una riga per occorrenza. Se una CVE compare su due host, le due righe mantengono le rispettive evidenze. [Loader](script/loader.py)
2. **Primo collegamento CVE → CWE.** Per ciascuna CVE vengono lette le attribuzioni presenti nello snapshot NVD, con fonte e ruolo `Primary` o `Secondary`. `weakness_evidence` conserva le attribuzioni originali. `cwe_ids` contiene le debolezze distinte e valide in CWE 5.0. Un valore come `NVD-CWE-noinfo` resta visibile come spiegazione del dato mancante e non genera riferimenti CAPEC.
3. **Ricerca dei candidati CWE → CAPEC → ATT&CK.** Il mapper trova i pattern CAPEC collegati direttamente alle CWE e segue solo i riferimenti tassonomici ATT&CK che risolvono a una tecnica Enterprise attiva. `related_capec` include anche i pattern privi di riferimenti ATT&CK. `catalogue_candidates` riporta le coppie CAPEC–tecnica disponibili per la revisione.
4. **Verifica nel contesto di ACME.** Il mapper confronta zona, host di destinazione e porta del servizio con le regole direzionali, tenendo conto dei wildcard. `policy_scope` vale `public` per gli ingressi da Internet, `internal` per quelli da altri host aziendali, `local` per i servizi con porta inventariata `0` e `unlisted` in assenza di una regola in ingresso. Una voce può avere sia `internal` sia `public`. `firewall_rules` riporta le regole corrispondenti nell'ordine di `network.json`. Quando la tecnica selezionata richiede un tipo di esposizione, il mapper verifica quel requisito prima di assegnarla.
5. **Decisione, tattiche e STRIDE.** Le selezioni motivate sono registrate nel file di revisione. Il mapper verifica i riferimenti usati, ricava le tattiche dal bundle Enterprise e scrive il tag STRIDE, la motivazione e le fonti della riga. Le voci senza tecnica restano nel CSV con stato `unmapped`. [Decisioni di revisione](data/task3/mapping_review.json) · [CSV dei mapping](output/task3/Attack_Library_Mapping.csv)

Un riferimento ufficiale tra due cataloghi può descrivere un comportamento diverso da quello della CVE in ACME. Sei CVE hanno prodotto candidati diretti. La revisione li ha conservati per rendere verificabile il confronto. Le 18 assegnazioni CVE accettate seguono cinque procedure ATT&CK, un'alternativa fondata su un pattern CAPEC e dodici alternative contestuali.

| Valore di `mapping_basis` | Evidenza che giustifica l'assegnazione |
| --- | --- |
| `catalogue chain` | Il pattern è collegato alla CWE e contiene il riferimento alla tecnica selezionata. Per MC2 la revisione assegna CWE-307 alla mancanza di blocco dei tentativi SSH. Il catalogo fornisce CWE-307 → CAPEC-49 → T1110.001. |
| `CAPEC alternative` | La revisione sceglie un pattern pertinente al comportamento e il mapper verifica che il pattern citi la tecnica. Per Grafana su H27, CAPEC-545 → T1005 classifica la raccolta di dati da risorse locali. CAPEC-545 non è tra i riferimenti diretti della CWE-22 riportata da NVD. |
| `ATT&CK procedure alternative` | Una relazione STIX attiva di tipo `uses` cita esattamente la CVE e punta alla tecnica scelta. Per CVE-2019-11510, la procedura documentata da ATT&CK e la policy in ingresso del gateway VPN H04 sostengono l'assegnazione T1190. |
| `contextual alternative` | La revisione collega il comportamento descritto dalla fonte alla tecnica e al servizio di ACME. Per CVE-2016-5195, il comportamento descritto riguarda l'aumento dei privilegi su un servizio locale, classificato come T1068. |

Il tag STRIDE segue la proprietà direttamente coinvolta nel caso specifico. L'acquisizione di privilegi o di capacità di esecuzione non autorizzate ricade in **Elevation of privilege**. L'accesso a file o la rivelazione dell'esistenza di account ricade in **Information disclosure**. L'uso di un'identità altrui o di credenziali predefinite ricade in **Spoofing**. Una stessa tecnica può quindi avere tag diversi. T1190 è *Information disclosure* per la lettura di file nel caso VPN ed è *Spoofing* per il caso Exchange, dove la fonte descrive l'uso dell'identità fidata del server. [Revisione delle assegnazioni](data/task3/mapping_review.json) · [Advisory Microsoft su Exchange](https://www.microsoft.com/en-us/security/blog/2021/03/02/hafnium-targeting-exchange-servers/)

## Come leggere i risultati

| Artefatto | Cosa contiene |
| --- | --- |
| [Attack_Library_Mapping.csv](output/task3/Attack_Library_Mapping.csv) | 26 righe di inventario, una per ciascuna delle 24 associazioni host–CVE e delle due misconfigurazioni. È il punto di partenza per verificare una decisione sulla singola voce. |
| [CVE_Coverage.csv](output/task3/CVE_Coverage.csv) | 22 righe, una per CVE distinta, con gli host interessati, il numero di occorrenze mappate, le tecniche e il motivo delle occorrenze rimaste aperte. Una CVE conta come mappata se ha almeno un'occorrenza mappata. |
| [ATTACK_Tactics.csv](output/task3/ATTACK_Tactics.csv) e [heatmap](output/task3/ATTACK_Tactic_Heatmap.png) | Conteggio e identificatori delle tecniche distinte per ciascuna delle 15 tattiche Enterprise, da Reconnaissance a Impact. |
| [Report PDF](output/task3/Task_3_Attack_Library_Mapping.pdf) e [sorgente LaTeX](report/task3.tex) | Sintesi delle decisioni, copertura, motivazioni dei casi aperti, regola STRIDE, heatmap, fonti e dichiarazione d'uso dell'IA. |

Per verificare le quattro CVE aperte, filtrare `status=unmapped` nel CSV di copertura. Per **CVE-2011-2523** l'inventario indica una versione FTP, mentre NVD circoscrive il caso a una specifica distribuzione alterata. Per **CVE-2012-2122** il pattern CAPEC-115 è pertinente all'aggiramento dell'autenticazione, ma il suo riferimento T1548 descrive meccanismi di elevazione dei privilegi e la voce riguarda il login al database. Per **CVE-2018-7600** e **CVE-2022-22965** i riferimenti diretti portano a comportamenti diversi da quelli documentati e la policy di ACME non elenca regole di ingresso per i servizi interessati. [Copertura e motivazioni](output/task3/CVE_Coverage.csv)

La heatmap ha una colonna per le sole CVE e una che include anche MC1 e MC2. Conta l'ID di ogni tecnica una volta per tattica, anche quando compare su più host. Le nove occorrenze associate a T1210, per esempio, valgono **1** nella riga *Lateral Movement*. Una tecnica può comparire in più tattiche se così la classifica il bundle. Nel complesso le CVE rappresentano **5 tecniche distinte**, che diventano **7** includendo le misconfigurazioni. Uno zero indica che nessuna tecnica selezionata è associata alla tattica. [Dati della heatmap](output/task3/ATTACK_Tactics.csv)

**Come interpretare l'esposizione.** La policy indica quali connessioni sono consentite nel modello. Configurazione effettiva del servizio, permessi applicativi e altri prerequisiti restano da accertare per valutare la fattibilità. MC1, per esempio, ha una classificazione per le credenziali predefinite e risulta `unlisted` nella policy. [Riga MC1 e altre evidenze](output/task3/Attack_Library_Mapping.csv)

## Come riprodurre il Task 3

Dal root del repository, con Python, `curl` e accesso ai cataloghi MITRE. La versione verificata è Python 3.14.0 con Matplotlib 3.10.8. L'ambiente virtuale e i cataloghi si possono tenere fuori dal repository.

```bash
python3 -m venv /tmp/acme-hw3-task3-venv
source /tmp/acme-hw3-task3-venv/bin/activate
python -m pip install matplotlib==3.10.8
python -B script/mapper.py --download --catalog-dir /tmp/acme-hw3-catalogues
python -B -m unittest discover -s test -p 'test_task3.py' -v
```

Il mapper stampa `CVE coverage: 18/22 (81.8%)` e aggiorna i tre CSV e la heatmap in `output/task3/`. Con i cataloghi già disponibili, si può omettere `--download` per eseguire il mapping offline. Per confrontare una rigenerazione con gli artefatti versionati, si può aggiungere `--output /tmp/acme-hw3-task3-check`.

Per ricostruire il PDF dopo aver generato la heatmap, usare `latexmk` con una distribuzione LaTeX.

```bash
report_dir=$(mktemp -d)
latexmk -pdf -outdir="$report_dir" report/task3.tex
cp "$report_dir/task3.pdf" output/task3/Task_3_Attack_Library_Mapping.pdf
```

I quattro test del Task 3 verificano la copertura di inventario e snapshot, la conservazione dei candidati scartati, il requisito di esposizione per una classificazione pubblica e il conteggio delle tecniche distinte. Durante lo sviluppo, una seconda esecuzione con gli stessi input ha prodotto CSV e PNG identici. [Test del Task 3](test/test_task3.py)

La suite generale include un test preesistente del Task 1 che cerca i DFD sotto `output/`. I diagrammi sono archiviati in `output/task1/`, quindi quel test restituisce un errore di percorso. Il comando qui sopra esegue la suite del Task 3.
