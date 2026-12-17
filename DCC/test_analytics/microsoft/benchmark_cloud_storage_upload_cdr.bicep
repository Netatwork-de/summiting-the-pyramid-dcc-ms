extension MicrosoftSecurity

resource detectionRule 'Microsoft.Security/detectionRules@2026-06-01-preview' = {
  id: 'R_BENCH_103'
  displayName: 'Benchmark - Upload Tool to Cloud Storage'
  status: 'enabled'
  queryCondition: {
    queryText: '''
    DeviceNetworkEvents
    | where Timestamp > ago(1h)
    | where RemoteUrl has_any ("drive.google.com", "dropbox.com", "mega.nz", "box.com", "sharepoint.com", "1drv.com")
    | where InitiatingProcessFileName in~ ("rclone.exe", "azcopy.exe", "megacmd.exe")
    | project Timestamp, DeviceId, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort
    '''
  }
  schedule: {
    frequency: 'PT1H'
  }
  detectionAction: {
    alertTemplate: {
      title: 'Benchmark - Cloud storage upload utility'
      severity: 'high'
      description: 'A known transfer utility connected to a cloud storage destination.'
      tactics: [
        {
          tactic: 'Exfiltration'
          techniques: [
            {
              technique: 'T1567'
              subTechniques: [
                'T1567.002'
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
        ips: [
          {
            addressColumn: 'RemoteIP'
            id: 'ip_0'
          }
        ]
        urls: [
          {
            addressColumn: 'RemoteUrl'
            id: 'url_0'
          }
        ]
      }
    }
  }
  description: 'Benchmark implementation: Upload tool to cloud storage.'
}
