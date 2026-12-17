extension MicrosoftSecurity

resource detectionRule 'Microsoft.Security/detectionRules@2026-06-01-preview' = {
  id: 'R_50343'
  displayName: '(NAW) (TEST-G) NightmareEclipse LegacyHive'
  status: 'enabled'
  queryCondition: {
      queryText: '''
      DeviceProcessEvents
      | where Timestamp > ago(30d)
      | join kind=inner (
          DeviceInfo
          | summarize arg_max(Timestamp, OSPlatform) by DeviceId
          | where OSPlatform contains "Windows"
      ) on DeviceId
      | where ProcessCommandLine has_any (
          "BaseNamedObjects",
          "BaseNamedObjectsRestricted",
          "GLOBALROOT",
          @"\RPC Control",
          @"\??\",
          @"\Device\"
      )
      | where FileName !in~ (
          "eseutil.exe",
          "pcaui.exe"
      )
      | where InitiatingProcessFileName !in~ (
          "mdmdiagnosticstool.exe",
          "wireshark.exe"
      )
      | project
          Timestamp,
          DeviceName,
          FileName,
          ProcessCommandLine,
          ProcessVersionInfoCompanyName,
          ProcessVersionInfoOriginalFileName,
          SHA256,
          InitiatingProcessFileName,
          InitiatingProcessCommandLine,
          InitiatingProcessAccountName,
          OSPlatform
      | order by Timestamp desc
      '''
    }
  schedule: {
      frequency: 'PT1H'
    }
  detectionAction: {
      alertTemplate: {
            title: '(TEST-G) Potential LegacyHive exploitation attempt detected on {{DeviceName}}'
            severity: 'medium'
            description: '''
            A process accessed Object Manager namespaces commonly associated with exploitation techniques related to LegacyHive. 
            Process: {{FileName}}
            Command line: {{ProcessCommandLine}}
            Host: {{DeviceName}}
            
            '''
            recommendedActions: 'Review the process command line and parent process. Validate whether the observed namespace access is expected. Check for privilege escalation, credential theft or follow-on activity on the host. Verify the executable signature and reputation.'
            tactics: [
                    {
                              tactic: 'PrivilegeEscalation'
                              techniques: [
                                          {
                                                        technique: 'T1548'
                                                        subTechniques: [
                                                                        'T1548.002'
                                                                        'T1548.001'
                                                                        'T1548.003'
                                                                        'T1548.004'
                                                                        'T1548.006'
                                                                        'T1548.005'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1134'
                                                        subTechniques: [
                                                                        'T1134.001'
                                                                        'T1134.002'
                                                                        'T1134.003'
                                                                        'T1134.004'
                                                                        'T1134.005'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1547'
                                                        subTechniques: [
                                                                        'T1547.001'
                                                                        'T1547.002'
                                                                        'T1547.003'
                                                                        'T1547.004'
                                                                        'T1547.005'
                                                                        'T1547.008'
                                                                        'T1547.009'
                                                                        'T1547.010'
                                                                        'T1547.012'
                                                                        'T1547.014'
                                                                        'T1547.006'
                                                                        'T1547.007'
                                                                        'T1547.015'
                                                                        'T1547.013'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1037'
                                                        subTechniques: [
                                                                        'T1037.001'
                                                                        'T1037.003'
                                                                        'T1037.002'
                                                                        'T1037.004'
                                                                        'T1037.005'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1543'
                                                        subTechniques: [
                                                                        'T1543.003'
                                                                        'T1543.001'
                                                                        'T1543.004'
                                                                        'T1543.002'
                                                                        'T1543.005'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1484'
                                                        subTechniques: [
                                                                        'T1484.001'
                                                                        'T1484.002'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1611'
                                                        subTechniques: []
                                                      }
                                          {
                                                        technique: 'T1546'
                                                        subTechniques: [
                                                                        'T1546.001'
                                                                        'T1546.002'
                                                                        'T1546.003'
                                                                        'T1546.007'
                                                                        'T1546.008'
                                                                        'T1546.009'
                                                                        'T1546.010'
                                                                        'T1546.011'
                                                                        'T1546.012'
                                                                        'T1546.013'
                                                                        'T1546.015'
                                                                        'T1546.016'
                                                                        'T1546.018'
                                                                        'T1546.004'
                                                                        'T1546.005'
                                                                        'T1546.006'
                                                                        'T1546.014'
                                                                        'T1546.017'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1068'
                                                        subTechniques: []
                                                      }
                                          {
                                                        technique: 'T1574'
                                                        subTechniques: [
                                                                        'T1574.001'
                                                                        'T1574.002'
                                                                        'T1574.005'
                                                                        'T1574.007'
                                                                        'T1574.008'
                                                                        'T1574.009'
                                                                        'T1574.010'
                                                                        'T1574.011'
                                                                        'T1574.012'
                                                                        'T1574.013'
                                                                        'T1574.014'
                                                                        'T1574.004'
                                                                        'T1574.006'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1055'
                                                        subTechniques: [
                                                                        'T1055.001'
                                                                        'T1055.002'
                                                                        'T1055.003'
                                                                        'T1055.004'
                                                                        'T1055.005'
                                                                        'T1055.011'
                                                                        'T1055.012'
                                                                        'T1055.013'
                                                                        'T1055.015'
                                                                        'T1055.008'
                                                                        'T1055.009'
                                                                        'T1055.014'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1053'
                                                        subTechniques: [
                                                                        'T1053.002'
                                                                        'T1053.005'
                                                                        'T1053.003'
                                                                        'T1053.006'
                                                                        'T1053.007'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1078'
                                                        subTechniques: [
                                                                        'T1078.001'
                                                                        'T1078.002'
                                                                        'T1078.003'
                                                                        'T1078.004'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1098'
                                                        subTechniques: [
                                                                        'T1098.002'
                                                                        'T1098.005'
                                                                        'T1098.007'
                                                                        'T1098.004'
                                                                        'T1098.001'
                                                                        'T1098.003'
                                                                        'T1098.006'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1626'
                                                        subTechniques: [
                                                                        'T1626.001'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T1404'
                                                        subTechniques: []
                                                      }
                                          {
                                                        technique: 'T1631'
                                                        subTechniques: [
                                                                        'T1631.001'
                                                                      ]
                                                      }
                                          {
                                                        technique: 'T0890'
                                                        subTechniques: []
                                                      }
                                          {
                                                        technique: 'T0874'
                                                        subTechniques: []
                                                      }
                                        ]
                            }
                  ]
            entityMappings: {
                    hosts: [
                              {
                                          nameColumn: 'DeviceName'
                                          id: 'host_0'
                                        }
                            ]
                  }
          }
      automatedActions: {
            isolateDevices: []
            stopAndQuarantineFiles: []
            blockFiles: []
            allowFiles: []
            disableUsers: []
            forceUserPasswordResets: []
            markUsersAsCompromised: []
            collectInvestigationPackages: []
            initiateInvestigations: []
            restrictAppExecutions: []
            runAntivirusScans: []
            hardDeleteEmails: []
            softDeleteEmails: []
            moveEmailsToInbox: []
            moveEmailsToDeletedItems: []
            moveEmailsToJunk: []
          }
    }
  description: 'Erkennt Prozesse, die auf Windows Object Manager Namespaces zugreifen, welche im Zusammenhang mit der LegacyHive-Schwachstelle (NightmareEclipse) beobachtet wurden. Die Regel filtert bekannte legitime Prozesse heraus und fokussiert auf potenziell verdächtige Zugriffe auf BaseNamedObjects, RPC Control, GLOBALROOT und Device-Pfade.'
}
