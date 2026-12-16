using Microsoft.MetadirectoryServices;
using System;
using System.Collections.Generic;
using System.IO;

namespace Granfeldt
{
    public partial class PowerShellManagementAgent : IDisposable, IMAExtensible2GetCapabilities, IMAExtensible2GetSchema, IMAExtensible2GetParameters, IMAExtensible2CallImport, IMAExtensible2CallExport, IMAExtensible2Password
    {
        IList<ConfigParameterDefinition> IMAExtensible2GetParameters.GetConfigParameters(System.Collections.ObjectModel.KeyedCollection<string, ConfigParameter> configParameters, ConfigParameterPage page)
        {
            Tracer.Enter("getconfigparameters");
            try
            {
                List<ConfigParameterDefinition> configParametersDefinitions = new List<ConfigParameterDefinition>();
                switch (page)
                {
                    case ConfigParameterPage.Connectivity:
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("The Schema script is called to retrieve the object and attribute definitions. This script should be accessible to the FIM Synchronization Service service account during configuration and refreshes of the schema."));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.SchemaScript, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateDividerParameter());
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("Authentication (optional): These credentials are passed as parameters to all scripts."));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.Username, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateEncryptedStringParameter(Constants.Parameters.Password, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.UsernameAux, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateEncryptedStringParameter(Constants.Parameters.PasswordAux, ""));

                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateDividerParameter());
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("Impersonation (optional): If username and password below are specified (domain optional), the specified user is used to run all scripts. If not specified, the scripts are run in the security context of the FIM Synchronization Service service account."));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.ImpersonationDomain, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.ImpersonationUsername, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateEncryptedStringParameter(Constants.Parameters.ImpersonationPassword, ""));

                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateDividerParameter());
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("PowerShell Engine Configuration: Select which PowerShell engine to use for script execution."));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateDropDownParameter(Constants.Parameters.PowerShellVersion, "Windows PowerShell 5.1,PowerShell 7", false, "Windows PowerShell 5.1"));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.PowerShell7ExecutablePath, ""));

                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateDividerParameter());
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("Specify any additional configuration parameters to be passed to the Powershell scripts. Each value should be on a seperate line and key and value seperated by a comma or equal sign (i.e. Environment=PROD)"));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateTextParameter(Constants.Parameters.ConfigurationParameters, ""));

                        break;
                    case ConfigParameterPage.Global:
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("Scripts"));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("These are the PowerShell scripts that are run on the different operations. You should specify the full path of the scripts. Path cannot include spaces or similar whitespaces."));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.ImportScript, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.ExportScript, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateCheckBoxParameter(Constants.Parameters.UsePagedImport, false));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateDividerParameter());
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("If you enable Password Management, this script is called for both password change and set (requires PCNS)."));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateStringParameter(Constants.Parameters.PasswordManagementScript, ""));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateDividerParameter());
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("The objects piped to the export script will normally be of type PSCustomObject. If you uncheck this, you will get objects of more complex type CSEntryChange instead (legacy behaviour). For more information on the CSEntryChange object type, please see MSDN Library."));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateCheckBoxParameter(Constants.Parameters.ExportSimpleObjects, true));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateDividerParameter());
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateLabelParameter("If the connector's PowerShell Version is set to PowerShell 7 (typically for parallel import features) but the export script doesn't need PS7-specific features, ticking this runs the export under Windows PowerShell 5.1 instead - eliminating pwsh.exe CLR cold start, runspace setup and module discovery on every event. Measured 1.3x to 3.5x faster end-to-end per account on ECMA2Host (~2 to ~11 seconds saved per export cycle), depending on the connector's per-account workload. Larger savings for lightweight per-account API calls; smaller for heavy I/O or multi-step lookup workflows. Import / schema / password continue to use the connector's selected PowerShell Version."));
                        configParametersDefinitions.Add(ConfigParameterDefinition.CreateCheckBoxParameter(Constants.Parameters.ExportUseWindowsPowerShell51, false));
                        break;
                    case ConfigParameterPage.Partition:
                        break;
                    case ConfigParameterPage.RunStep:
                        break;
                }
                return configParametersDefinitions;
            }
            catch (Exception ex)
            {
                Tracer.TraceError("getconfigparameters", ex);
                throw;
            }
            finally
            {
                Tracer.Exit("getconfigparameters");
            }
        }
        ParameterValidationResult IMAExtensible2GetParameters.ValidateConfigParameters(System.Collections.ObjectModel.KeyedCollection<string, ConfigParameter> configParameters, ConfigParameterPage page)
        {
            try
            {
                Tracer.Enter("validateconfigparameters");
                ParameterValidationResult failure = null;
                if (page == ConfigParameterPage.Connectivity)
                {
                    failure = ValidateFilePath(configParameters, Constants.Parameters.SchemaScript, "Schema script", null);
                    if (failure != null) return failure;

                    // Validate PowerShell 7 path if selected
                    if (configParameters.Contains(Constants.Parameters.PowerShellVersion) &&
                        configParameters[Constants.Parameters.PowerShellVersion]?.Value == "PowerShell 7")
                    {
                        failure = ValidateFilePath(configParameters, Constants.Parameters.PowerShell7ExecutablePath, "PowerShell 7 executable",
                            "PowerShell 7 Executable Path is required when PowerShell 7 is selected.");
                        if (failure != null) return failure;
                    }
                }
                if (page == ConfigParameterPage.Global)
                {
                    failure = ValidateFilePath(configParameters, Constants.Parameters.ImportScript, "Import script", null)
                        ?? ValidateFilePath(configParameters, Constants.Parameters.ExportScript, "Export script", null)
                        ?? ValidateFilePath(configParameters, Constants.Parameters.PasswordManagementScript, "Password Management script",
                            "Password Management Script must be specified. If you do not use password management, point to an empty script.");
                    if (failure != null) return failure;
                }
            }
            catch (Exception ex)
            {
                Tracer.TraceError("validateconfigparameters", ex);
                throw;
            }
            finally
            {
                Tracer.Exit("validateconfigparameters");
            }
            return new ParameterValidationResult(ParameterValidationResultCode.Success, "", "");
        }

        /// <summary>
        /// Validates that a configuration parameter contains a path to an existing file.
        /// Returns null if the path is valid, otherwise a failure result on the parameter.
        /// </summary>
        static ParameterValidationResult ValidateFilePath(System.Collections.ObjectModel.KeyedCollection<string, ConfigParameter> configParameters, string parameterName, string displayName, string emptyMessage)
        {
            string value = configParameters.Contains(parameterName) ? configParameters[parameterName]?.Value : null;
            if (string.IsNullOrWhiteSpace(value))
            {
                return new ParameterValidationResult(ParameterValidationResultCode.Failure,
                    emptyMessage ?? string.Format("{0} must be specified.", displayName),
                    parameterName);
            }

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(value);
            }
            catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException)
            {
                return new ParameterValidationResult(ParameterValidationResultCode.Failure,
                    string.Format("The path of the {0} '{1}' is not valid: {2}", displayName, value, ex.Message),
                    parameterName);
            }

            if (!File.Exists(fullPath))
            {
                return new ParameterValidationResult(ParameterValidationResultCode.Failure,
                    string.Format("Can not find or access {0} '{1}'. Please make sure that the FIM Synchronization Service service account can read and access this file.", displayName, fullPath),
                    parameterName);
            }
            return null;
        }
        public void InitializeConfigParameters(System.Collections.ObjectModel.KeyedCollection<string, ConfigParameter> configParameters)
        {
            Tracer.Enter("initializeconfigparameters");
            try
            {
                if (configParameters != null)
                {
                    Tracer.TraceInformation("config-parameters-count: {0}", configParameters.Count);
                    
                    foreach (ConfigParameter cp in configParameters)
                    {
                        Tracer.TraceInformation("{0}: '{1}'", cp.Name, cp.IsEncrypted ? "*** secret ***" : cp.Value);

                        if (cp.Name.Equals(Constants.Parameters.PowerShellVersion))
                        {
                            SelectedPowerShellEngine = configParameters[cp.Name].Value == "PowerShell 7" ? PowerShellEngineVersion.PowerShell7 : PowerShellEngineVersion.WindowsPowerShell51;
                        }
                        if (cp.Name.Equals(Constants.Parameters.PowerShell7ExecutablePath))
                        {
                            PowerShell7ExecutablePath = configParameters[cp.Name].Value ?? PowerShell7ExecutablePath; // "C:/Program Files/PowerShell/7/pwsh.exe";
                        }
                        
                        if (cp.Name.Equals(Constants.Parameters.Username)) Username = configParameters[cp.Name].Value;
                        if (cp.Name.Equals(Constants.Parameters.Password))
                        {
                            Password = configParameters[cp.Name].SecureValue.ConvertToUnsecureString();
                            SecureStringPassword = configParameters[cp.Name].SecureValue;
                        }

                        if (cp.Name.Equals(Constants.Parameters.UsernameAux)) UsernameAux = configParameters[cp.Name].Value;
                        if (cp.Name.Equals(Constants.Parameters.PasswordAux))
                        {
                            PasswordAux = configParameters[cp.Name].SecureValue.ConvertToUnsecureString();
                            SecureStringPasswordAux = configParameters[cp.Name].SecureValue;
                        }
                        if (cp.Name.Equals(Constants.Parameters.ConfigurationParameters))
                        {
                            // Split on newlines without using regex to avoid issues with file paths containing backslashes
                            string configValue = configParameters[cp.Name].Value ?? string.Empty;
                            string[] result = configValue.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                            if (result != null)
                            {
                                foreach (string s in result)
                                {
                                    string key = null;
                                    string value = null;
                                    if (getConfigurationParameter(s, out key, out value))
                                    {
                                        Tracer.TraceInformation("configuration-parameter key: '{0}', value: '{1}'", key, value);
                                        if (ConfigurationParameter.ContainsKey(key))
                                        {
                                            Tracer.TraceWarning("duplicate-configuration key: {0}", 1, key);
                                        }
                                        else
                                        {
                                            ConfigurationParameter.Add(key, value);
                                        }
                                    }
                                }
                            }
                        }

                        if (cp.Name.Equals(Constants.Parameters.ImpersonationDomain)) impersonationUserDomain = configParameters[cp.Name].Value;
                        if (cp.Name.Equals(Constants.Parameters.ImpersonationUsername)) impersonationUsername = configParameters[cp.Name].Value;
                        if (cp.Name.Equals(Constants.Parameters.ImpersonationPassword)) impersonationUserPassword = configParameters[cp.Name].SecureValue.ConvertToUnsecureString();

                        if (cp.Name.Equals(Constants.Parameters.SchemaScript))
                        {
                            schemaScriptPath = configParameters[cp.Name].Value;
                        }
                        if (cp.Name.Equals(Constants.Parameters.ImportScript))
                        {
                            importScriptPath = configParameters[cp.Name].Value;
                        }
                        if (cp.Name.Equals(Constants.Parameters.ExportScript))
                        {
                            exportScriptPath = configParameters[cp.Name].Value;
                        }
                        if (cp.Name.Equals(Constants.Parameters.PasswordManagementScript))
                        {
                            passwordManagementScriptPath = configParameters[cp.Name].Value;
                        }
                        if (cp.Name.Equals(Constants.Parameters.ExportSimpleObjects)) exportSimpleObjects = configParameters[cp.Name].Value == "0" ? false : true;
                        if (cp.Name.Equals(Constants.Parameters.UsePagedImport)) usePagedImport = configParameters[cp.Name].Value == "0" ? false : true;
                        if (cp.Name.Equals(Constants.Parameters.ExportUseWindowsPowerShell51)) exportUseWindowsPowerShell51 = configParameters[cp.Name].Value == "0" ? false : true;
                    }
                }

            }
            catch (Exception ex)
            {
                Tracer.TraceError("initializeconfigparameters", ex);
                throw;
            }
            finally
            {
                Tracer.Exit("initializeconfigparameters");
            }
        }

        bool getConfigurationParameter(string input, out string key, out string value)
        {
            key = null;
            value = null;
            
            if (string.IsNullOrWhiteSpace(input))
            {
                return false;
            }

            // Find the first occurrence of = or , 
            int separatorIndex = -1;
            
            int equalsIndex = input.IndexOf('=');
            int commaIndex = input.IndexOf(',');
            
            if (equalsIndex >= 0 && (commaIndex < 0 || equalsIndex < commaIndex))
            {
                separatorIndex = equalsIndex;
            }
            else if (commaIndex >= 0)
            {
                separatorIndex = commaIndex;
            }
            
            if (separatorIndex > 0)
            {
                key = input.Substring(0, separatorIndex).Trim();
                if (separatorIndex + 1 < input.Length)
                {
                    value = input.Substring(separatorIndex + 1);
                }
                else
                {
                    value = string.Empty;
                }
                return !string.IsNullOrWhiteSpace(key);
            }
            
            // If no separator found, treat the entire input as the key
            key = input.Trim();
            value = string.Empty;
            return !string.IsNullOrWhiteSpace(key);
        }
    }

}
