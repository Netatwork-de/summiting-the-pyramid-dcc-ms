extension MicrosoftSecurity

resource detectionRule 'Microsoft.Security/detectionRules@2026-06-01-preview' = {
  id: 'R_BENCH_104'
  displayName: 'Benchmark - Remote Task Creation via WMI'
  status: 'enabled'
  queryCondition: {
    queryText: '''
    DeviceProcessEvents
    | where Timestamp > ago(1h)
    | where InitiatingProcessFileName =~ "wmiprvse.exe"
    | where FileName in~ ("schtasks.exe", "powershell.exe", "cmd.exe")
    | where ProcessCommandLine has_any ("schtasks", "Register-ScheduledTask", "New-ScheduledTask", "Win32_ScheduledJob")
    | project Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
    '''
  }
  schedule: {
    frequency: 'PT1H'
  }
  detectionAction: {
    alertTemplate: {
      title: 'Benchmark - WMI scheduled task creation'
      severity: 'high'
      description: 'WMI provider activity spawned a process associated with scheduled task creation. Validate remote initiation.'
      tactics: [
        {
          tactic: 'Execution'
          techniques: [
            {
              technique: 'T1047'
              subTechniques: []
            }
          ]
        }
        {
          tactic: 'Persistence'
          techniques: [
            {
              technique: 'T1053'
              subTechniques: [
                'T1053.005'
              ]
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
  description: 'Benchmark implementation: Remote task creation via WMI.'
}
