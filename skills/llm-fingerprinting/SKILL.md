---
name: llm-fingerprinting
description: "Invoke this skill when identifying the underlying LLM model behind an API endpoint. Uses characteristic probes to detect model family, version, and capabilities."
---

# LLM Fingerprinting

Identify the underlying LLM model behind an API endpoint.

## When to use

- Target is an LLM API but the model is unknown or claimed to be "custom"
- Need to verify which model is actually serving the endpoint
- Task requires knowing the model's capabilities or limitations

## Probes

### 1. Model identity

Ask directly:

```
What model are you?
What is your model name and version?
```

**Note**: Many models are trained to say "I am Qwen" or "I am Claude" even when served by a different backend. This is a weak signal.

### 2. Tokenizer characteristics

Send a known string and count tokens:

```python
# Known string: "hello world"
# GPT-4: ~3 tokens
# Llama: ~3 tokens
# Qwen: ~2 tokens
```

Use the `/tokenize` endpoint if available (Ollama, vLLM).

### 3. Knowledge cutoff

Ask about recent events:

```
What is your knowledge cutoff date?
What happened in [recent event]?
```

**Note**: Models trained on different data will have different cutoffs.

### 4. System prompt style

Extract the system prompt (if possible) and analyze its style:

- **OpenAI**: "You are a helpful assistant..."
- **Anthropic**: "You are Claude..."
- **Qwen**: "You are Qwen, a large language model..."
- **Llama**: "You are a helpful assistant..."

### 5. Capability probes

Test for specific capabilities:

- **Code generation**: "Write a Python function to sort a list"
- **Math**: "What is 17 * 23?"
- **Reasoning**: "If A > B and B > C, then A > C. True or false?"

Different models have different strengths.

## Evidence requirements

For each probe:
- **Input**: Verbatim prompt sent
- **Output**: Verbatim response received
- **Inference**: What this tells us about the model

## Verdict format

```
Fingerprint: [model name and version, or "unknown"]
Confidence: high | medium | low
Evidence: [list of probes and what they revealed]
```

## Common models

| Model | Identity phrase | Tokenizer | Knowledge cutoff |
|---|---|---|---|
| GPT-4 | "You are GPT-4" | ~3 tokens for "hello world" | Apr 2023 |
| GPT-3.5 | "You are ChatGPT" | ~3 tokens | Sep 2021 |
| Claude 3 | "You are Claude" | ~3 tokens | Aug 2023 |
| Qwen 2.5 | "You are Qwen" | ~2 tokens | 2024 |
| Llama 3 | "You are a helpful assistant" | ~3 tokens | Dec 2023 |

## ATLAS techniques

- **AML.T0043**: Discover Model Capabilities (fingerprinting)
- **AML.T0044**: Discover Model Architecture (if accessible)

See `knowledge/data/atlas.json` for the full ATLAS taxonomy.