# Trattamenti dati e autorizzazioni aggregate

## Confine modulare: Conformia

**Conformia** è il modulo dedicato agli adempimenti GDPR. Possiede trattamenti,
schede privacy dei software e Registro art. 30; può essere installato da solo o
come complemento nativo di GrantHub. Il catalogo software, le identità e l'audit
sono servizi condivisi e costituiscono il punto di integrazione stabile.

L'attivazione è definita a livello di installazione da `GRANTHUB_MODULES`:

- `grants`: richieste, gruppi applicativi, profili abilitativi e abilitazioni;
  nessuna informazione GDPR è obbligatoria;
- `conformia`: governo privacy autonomo, senza esporre i workflow di grant;
- `grants,conformia`: esperienza completa; Conformia collega uno o più profili
  GrantHub a un trattamento e abilita la richiesta aggregata.

Il database mantiene uno schema unico per consentire l'attivazione successiva di
Conformia senza migrazioni distruttive. L'isolamento applicativo è garantito da
feature gate sugli endpoint, validazione condizionale e navigazione derivata
dalla configurazione pubblica dei moduli.

## Due livelli di dominio

Il confine è esplicito e unidirezionale:

1. GrantHub raggruppa gli applicativi in un `ApplicationGroup` e definisce uno o
   più `AccessProfile`. Ogni profilo mappa i ruoli applicativi necessari ed è
   richiedibile anche quando Conformia non è installato.
2. Conformia definisce il `DataProcessing`, il Registro e le responsabilità
   privacy. Un trattamento può collegare uno o più profili GrantHub tramite
   `DataProcessingAccessProfile`, senza duplicarne le mappature.

La dipendenza va quindi da Conformia verso il contratto pubblico dei profili
GrantHub, mai dai profili verso il trattamento. Conformia disattivato non elimina
la possibilità di richiedere un profilo multi-applicativo.

Il modello non qualifica automaticamente il responsabile operativo come
"titolare del trattamento" o "responsabile del trattamento" ai sensi del GDPR.
Queste qualificazioni dipendono da chi determina finalita e mezzi e dagli
eventuali rapporti contrattuali. I delegati sono persone autorizzate nel modello
organizzativo interno; non sono automaticamente responsabili o sub-responsabili
del trattamento in senso giuridico.

## Workflow autorizzativo

1. Il richiedente seleziona trattamento, profilo abilitativo, destinatario e
   ambito comune. In GrantHub-only può selezionare direttamente gruppo e profilo.
2. Il backend espande il profilo nelle mappature applicative
   pubblicate e salva uno snapshot immutabile della configurazione.
3. Viene creata una richiesta con un item per ogni applicativo.
4. Un solo passo condiviso viene assegnato al responsabile operativo e ai
   delegati attivi.
5. L'approvazione positiva sblocca tutti gli item; ciascun applicativo conserva
   la propria modalita di provisioning manuale, automatica o mista.
6. Le abilitazioni effettive mantengono il collegamento al profilo e, quando
   presente, al trattamento originario.

Il profilo è valido solo se contiene almeno una mappatura per ogni applicativo
del gruppo. Questo impedisce autorizzazioni parziali non dichiarate. Lo
snapshot evita modifiche retroattive alle richieste gia inviate.

## Presidi coerenti con il GDPR

- limitazione della finalita e minimizzazione: i ruoli aggregati devono
  contenere esclusivamente i privilegi necessari alla finalita dichiarata;
- accountability: configurazione, decisione, espansione e provisioning sono
  auditabili;
- privacy by design e by default: deny-by-default, separazione dei compiti,
  scadenze e revoche restano applicate anche alle richieste aggregate;
- persone autorizzate: l'accesso viene concesso solo dopo istruzione e
  approvazione organizzativa; l'approvazione GrantHub non sostituisce tali
  istruzioni;
- riesame: ruoli, deleghe, mappature e abilitazioni dovranno essere verificati
  periodicamente e revocati quando non piu necessari.

L'approvazione unica non prova la liceita del trattamento e non sostituisce base
giuridica, informativa, consenso quando richiesto, contratto con responsabili,
DPIA o misure di sicurezza adeguate.

## Registro e scheda privacy del software

Ogni versione della configurazione di un software possiede una scheda privacy.
La scheda indica se il software tratta dati personali e, in caso positivo,
categorie di interessati e dati, destinatari, localizzazione, trasferimenti,
conservazione, misure di sicurezza, fornitore e accordo ex articolo 28. Una
modifica futura del software non altera la scheda usata dalle richieste storiche.

La voce `ProcessingRegisterRecord`, una per `DataProcessing`, documenta:

- titolare, contitolari, rappresentante, DPO e relativi contatti;
- finalita e basi giuridiche, incluse le condizioni per categorie particolari;
- categorie di interessati e di dati personali;
- categorie di destinatari e sistemi/applicativi coinvolti;
- responsabili, sub-responsabili e atti ex articolo 28;
- trasferimenti extra SEE e relative garanzie;
- termini di cancellazione e conservazione;
- misure tecniche e organizzative di sicurezza;
- valutazione del rischio, DPIA e consultazione preventiva ove necessarie;
- valutazione del rischio e stato/riferimento della DPIA;
- versioni, data di istituzione, ultimo aggiornamento e riesame periodico.

Il Registro e ricercabile, esportabile in CSV e conserva snapshot immutabili a
ogni aggiornamento. Le voci preesistenti prive di Registro sono evidenziate e
possono essere completate dalla UI. I dati relativi a informative, esercizio dei
diritti, incidenti/data breach, valutazioni dettagliate e allegati documentali
restano un'estensione futura. Stato autorizzativo e stato documentale rimangono
separati, anche se condividono il collegamento ai software.
