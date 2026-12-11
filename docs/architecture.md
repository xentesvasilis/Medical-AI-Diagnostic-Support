# Architecture

## Implemented synthetic demo

~~~mermaid
flowchart LR
    Browser["Browser with a synthetic account"] -->|"Loopback HTTPS"| Flask["Flask routes and Jinja views"]
    Flask --> Auth["Signed session, version check and CSRF"]
    Auth --> SQLite[("Local synthetic SQLite")]
    Flask --> Intake["Bounded UTF-8 intake"]
    Intake --> Discard["Validate and discard"]
    Flask --> Disabled["Explicit model-unavailable state"]
~~~

The database is scoped to the local `instance/` directory. It stores synthetic account information, salted scrypt hashes and session versions. Password reset and logout advance the session version, invalidating an older signed cookie. Flask applies the request and document size limits. The text fixture is validated and its content is not returned in the response or persisted by the app. No external service participates in the flow.

## Private research design, shown conceptually

~~~mermaid
flowchart LR
    Input["Local documents and manual input"] --> Extract["Local extraction and normalization"]
    Extract --> Features["TF-IDF text features"]
    Features --> Hierarchy["Hierarchical classifier"]
    Features --> Direct["Direct multiclass classifier"]
    Features --> Lab["Auxiliary laboratory-text classifier"]
    Hierarchy --> Compare["Consensus and disagreement review"]
    Direct --> Compare
    Lab --> Compare
    Hierarchy --> Attribution["Linear feature contributions"]
    Evidence["Rule-based clinical and laboratory context"] --> Review["Clinician review interface"]
    Attribution --> Review
    Compare --> Review
~~~

The source-attribution experiment compared document sections conceptually. The private architecture is described at a high level. This repository contains none of its datasets, fitted models, evaluation records or medical document extraction code.

