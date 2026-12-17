extension MicrosoftSecurity

resource detectionRule 'Microsoft.Security/detectionRules@2026-06-01-preview' = {
  id: 'R_BENCH_101'
  displayName: 'Benchmark - Email-based Internal Spearphishing'
  status: 'enabled'
  queryCondition: {
    queryText: '''
    let ClickedInternalPhish = UrlClickEvents
    | where Timestamp > ago(1d)
    | where Workload =~ "Email"
    | where ThreatTypes has "Phish"
    | where IsClickedThrough == true
    | project NetworkMessageId, Timestamp, AccountUpn, Url;
    EmailEvents
    | where Timestamp > ago(1d)
    | where EmailDirection =~ "Intra-org"
    | where ThreatTypes has "Phish"
    | join kind=inner ClickedInternalPhish on NetworkMessageId
    | project Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, AccountUpn, Url
    '''
  }
  schedule: {
    frequency: 'PT1H'
  }
  detectionAction: {
    alertTemplate: {
      title: 'Benchmark - Internal spearphishing click-through'
      severity: 'high'
      description: 'An internally delivered phishing message was followed by a click-through.'
      tactics: [
        {
          tactic: 'LateralMovement'
          techniques: [
            {
              technique: 'T1534'
              subTechniques: []
            }
          ]
        }
      ]
      entityMappings: {
        mailboxes: [
          {
            primaryAddressColumn: 'RecipientEmailAddress'
            id: 'mailbox_0'
          }
          {
            primaryAddressColumn: 'SenderFromAddress'
            id: 'mailbox_1'
          }
        ]
      }
    }
  }
  description: 'Benchmark implementation: Email-based Internal Spearphishing.'
}
