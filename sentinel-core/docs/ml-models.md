# Models

A node does not need a trained model: host alerts and attack chains come from
rules over commands (see [detections](detections.md) and
[attack chains](attack-chains.md)). The optional language model only explains.

The XGBoost, LSTM, Isolation Forest and autoencoder ensemble in
`backend/ai-engine` and the PPO agent in `backend/drl-engine` are research code.
There are no production accuracy figures. The DRL engine is part of
`--profile full` only, not of a node. Training scripts: [`training/`](../training/).
