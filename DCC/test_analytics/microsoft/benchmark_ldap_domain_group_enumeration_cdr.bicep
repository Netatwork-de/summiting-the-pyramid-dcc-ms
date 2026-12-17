extension MicrosoftSecurity

resource detectionRule 'Microsoft.Security/detectionRules@2026-06-01-preview' = {
  id: 'R_BENCH_105'
  displayName: 'Benchmark - LDAP Query Domain Group Enumeration'
  status: 'enabled'
  queryCondition: {
    queryText: '''
    IdentityQueryEvents
    | where Timestamp > ago(1h)
    | where Protocol =~ "LDAP"
    | where QueryType =~ "QueryGroup"
    | where Query has_any ("objectCategory=group", "objectClass=group")
    | where isnotempty(QueryTarget)
    | project Timestamp, DeviceName, AccountName, AccountDomain, QueryType, QueryTarget, Query, DestinationDeviceName, IPAddress
    '''
  }
  schedule: {
    frequency: 'PT1H'
  }
  detectionAction: {
    alertTemplate: {
      title: 'Benchmark - LDAP domain group enumeration'
      severity: 'medium'
      description: 'An LDAP query requested domain group objects.'
      tactics: [
        {
          tactic: 'Discovery'
          techniques: [
            {
              technique: 'T1069'
              subTechniques: [
                'T1069.002'
              ]
            }
          ]
        }
      ]
      entityMappings: {
        ips: [
          {
            addressColumn: 'IPAddress'
            id: 'ip_0'
          }
        ]
      }
    }
  }
  description: 'Benchmark implementation: LDAP Query Domain Group Enumeration.'
}
