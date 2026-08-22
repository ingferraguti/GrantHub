# GrantHub

GrantHub è un prototipo di governo centralizzato delle abilitazioni applicative. Gestisce catalogo e form configurabili, richieste multi-applicativo, workflow approvativi, provisioning manuale/automatico simulato, grant effettivi, revoche, cessazioni, notifiche e audit append-only.

Gli adempimenti GDPR costituiscono il modulo accessorio **Conformia**. I due
moduli condividono nativamente identità, catalogo software e audit, ma possono
essere attivati separatamente per installazione:

```dotenv
# Solo richieste e abilitazioni: nessun dato GDPR richiesto
GRANTHUB_MODULES=grants

# Conformia autonomo: inventario privacy, trattamenti e Registro art. 30
GRANTHUB_MODULES=conformia

# Esperienza integrata (valore predefinito)
GRANTHUB_MODULES=grants,conformia
```

La configurazione effettiva è pubblicata da `GET /api/v1/modules`; gli endpoint
di un modulo disattivato rispondono con `404 MODULE_DISABLED`. Con il solo modulo
GrantHub la scheda privacy non viene né validata né salvata durante il censimento
di un applicativo. Con entrambi i moduli attivi restano disponibili la scheda
Conformia versionata e la richiesta integrata per trattamento.

GrantHub conserva autonomamente due livelli aggregati: un **gruppo applicativo**
riunisce più software e un **profilo abilitativo** associa a ciascuno i ruoli da
concedere. Il profilo può essere richiesto anche in un'installazione GrantHub-only.
Quando Conformia è attivo, uno o più profili possono essere collegati a un
trattamento; Conformia aggiunge l'autorizzazione del responsabile del trattamento
senza duplicare o possedere le mappature dei ruoli applicativi.

Tutti i dati dimostrativi sono sintetici e usano il dominio riservato `example.invalid`.

## Avvio rapido

Requisiti: Python 3.12+ e Node.js 20.19+.

```powershell
python -m pip install -e ".[dev]"
python scripts/bootstrap_dev.py --reset
python -m granthub.main
```

In un secondo terminale:

```powershell
cd frontend
npm install
npm run dev
```

Aprire [http://localhost:5173](http://localhost:5173). La documentazione OpenAPI è disponibile su [http://localhost:8000/docs](http://localhost:8000/docs).

La UI include un selettore di identità esclusivamente per lo sviluppo. Permette di provare i profili richiedente, responsabile privacy, responsabile applicativo, tecnico, responsabile gerarchico, amministratore funzionale/tecnico e auditor. L'header `X-GrantHub-User` che lo supporta viene disabilitato quando `GRANTHUB_ENV=production`.

## Scenario dimostrativo consigliato

1. Come **Utente sintetico 1**, creare una richiesta per “ERP sintetico”, selezionando il ruolo READ, l'unità Alpha IT, la finalità Operations e compilando la motivazione.
2. Come **Utente sintetico 4**, approvare il passaggio privacy.
3. Come **Utente sintetico 2**, approvare il passaggio applicativo.
4. Come **Utente sintetico 3**, confermare la verifica tecnica del provisioning misto.
5. Consultare il grant attivo, poi revocarlo come **Utente sintetico 5** e completare la revoca come tecnico.
6. Come auditor, verificare ed esportare la sequenza completa degli eventi.

Il CRM dimostra il provisioning automatico; il Data Warehouse dimostra firma simulata ed esecuzione manuale.

## Trattamenti dati aggregati

Il gruppo sintetico **Piattaforme clienti** contiene ERP e CRM; il profilo
**Operatore clienti** mappa i rispettivi ruoli READ ed è richiedibile direttamente
in GrantHub. Conformia collega lo stesso profilo al trattamento **Gestione
operativa clienti**. La richiesta crea due item applicativi, conserva lo snapshot
del profilo e, dopo l'autorizzazione del trattamento, avvia il provisioning
specifico di ciascun applicativo.

Ogni trattamento include ora una voce versionata del Registro art. 30, mentre
ogni software censito possiede una scheda privacy legata alla versione della
configurazione. Il bundle autorizzativo non prova da solo la liceita del
trattamento e resta distinto dalla documentazione GDPR. Dettagli e limiti sono in
[docs/architecture/data-processings-gdpr.md](docs/architecture/data-processings-gdpr.md).

## Verifiche

```powershell
python -m pytest -q
cd frontend
npm run build
```

I test backend coprono modello dati, autenticazione/RBAC/ABAC, configurazione e
schede privacy versionate, Registro dei trattamenti, approvazioni, restituzione
per integrazione, firma simulata, provisioning manuale/automatico, revoche, job
cessazioni e audit.

## Architettura

- `granthub/web.py`: API REST FastAPI sotto `/api/v1`, errori uniformi e correlation ID.
- `granthub/services.py`: servizi di catalogo e ciclo di vita, transizioni e controlli autorizzativi.
- `granthub/adapters.py`: directory, provisioning, firma, notifiche e storage allegati sostituibili.
- `migrations/`: schema SQLite ordinato e versionato.
- `frontend/`: SPA React/TypeScript/Vite in italiano.
- `seeds/dev_seed.py`: persone, applicativi e ruoli esclusivamente sintetici.

Le decisioni e i limiti del prototipo sono descritti in [docs/architecture/prototype.md](docs/architecture/prototype.md).

## Limiti intenzionali

OIDC aziendale, email, ticketing, firma qualificata, IAM/LDAP/AD e antivirus sono simulati dietro adapter. SQLite, storage locale e job avviati dall'amministratore sono adatti al prototipo, non a una messa in produzione. Prima dell'industrializzazione sono previsti PostgreSQL, object storage, secret manager, scheduler, osservabilità e verifiche formali GDPR/sicurezza.
