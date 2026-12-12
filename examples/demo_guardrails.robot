*** Settings ***
Library    AIGuard

*** Test Cases ***
Validate JSON Schema Contract
    ${schema}=    Set Variable    {"required":["intent","confidence"],"properties":{"intent":{"type":"string"},"confidence":{"type":"number"}}}
    ${payload}=    Set Variable    {"intent":"refund","confidence":0.94}
    ${parsed}=    Assert JSON Schema Contract    ${payload}    ${schema}
    Should Be Equal    ${parsed}[intent]    refund

Redact Sensitive PII From Agent Output
    ${raw}=    Set Variable    Contact alice@acme.com or +91 9876543210 with key sk-1234567890abcdef1234
    ${clean}=    Redact Sensitive Data    ${raw}
    Should Not Contain    ${clean}    alice@acme.com
    Should Not Contain    ${clean}    9876543210
    Should Not Contain    ${clean}    sk-1234567890abcdef1234

Block Unsafe SQL Mutations
    ${safe}=    Assert Policy Compliance    SELECT id, status FROM orders WHERE id = 42
    Should Be True    ${safe}

Verify Deterministic Semantic Equivalence
    ${score}=    Verify Semantic Equivalence    Your refund has been approved    Your refund is approved    threshold=0.6
    Should Be True    ${score} >= 0.6
