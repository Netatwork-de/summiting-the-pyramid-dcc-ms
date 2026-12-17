extension MicrosoftSecurity

resource detectionRule 'Microsoft.Security/detectionRules@2026-06-01-preview' = {
  id: 'R_BENCH_102'
  displayName: 'Benchmark - Local Registry Modification'
  status: 'enabled'
  queryCondition: {
    queryText: '''
    DeviceRegistryEvents
    | where Timestamp > ago(1h)
    | where ActionType in~ ("RegistryValueSet", "RegistryKeyCreated", "RegistryValueDeleted", "RegistryKeyDeleted")
    | where RegistryKey has_any ("Run", "RunOnce", "Winlogon", "DisableRealtimeMonitoring", "DisableAntiSpyware")
    | project Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine
    '''
  }
  schedule: {
    frequency: 'PT1H'
  }
  detectionAction: {
    alertTemplate: {
      title: 'Benchmark - Local registry modification'
      severity: 'medium'
      description: 'A registry value or key was changed in a persistence- or security-sensitive location.'
      tactics: [
        {
          tactic: 'DefenseEvasion'
          techniques: [
            {
              technique: 'T1112'
              subTechniques: []
            }
          ]
        }
      ]
      entityMappings: {
        hosts: [
          {
            deviceIdColumn: 'DeviceId'
            id: 'host_0'
          }
        ]
      }
    }
  }
  description: 'Benchmark implementation: Local Registry Modification.'
}
