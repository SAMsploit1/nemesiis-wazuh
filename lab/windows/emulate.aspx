<%@ Page Language="C#" %>
<%@ Import Namespace="System.Diagnostics" %>
<%@ Import Namespace="System.IO" %>
<%--
  NemesIIS post-exploitation EMULATOR for the Wazuh lab. Not an exploit.

  It reproduces the host telemetry published for NemesIIS intrusions
  (w3wp.exe child processes, output files, machineKey searches, a dropped
  .aspx) using fixed, harmless commands. It accepts no command input: the
  "step" parameter only selects one of the actions below. It answers local
  requests only. Never deploy it on a real server.
--%>
<script runat="server">
    const string Marker = @"C:\Windows\Temp\o_lab001.txt";
    const string Cradle = @"C:\Windows\Temp\nemesiis-lab.htm";

    void Run(string file, string args)
    {
        var psi = new ProcessStartInfo(file, args) { UseShellExecute = false, CreateNoWindow = true };
        using (var p = Process.Start(psi)) { p.WaitForExit(30000); }
    }

    string ShellPath() { return Server.MapPath("~/aspnet_client/_vti_1ab2c3.aspx"); }

    protected void Page_Load(object sender, EventArgs e)
    {
        Response.ContentType = "text/plain";
        if (!Request.IsLocal) { Response.StatusCode = 403; Response.Write("local requests only"); return; }

        switch (Request.QueryString["step"])
        {
            case "whoami":      // recon tool started directly by w3wp.exe (rule 114280)
                Run("whoami.exe", "");
                break;
            case "marker":      // cmd.exe with the published marker and output redirect (114281, 114292)
                Run("cmd.exe", "/c echo NEMESIIS-RCE:lab & whoami > " + Marker + " 2>&1");
                break;
            case "machinekey":  // read-only machineKey search, as seen in intrusions (114284)
                Run("findstr.exe", "/s /i /c:\"machineKey\" \"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Config\\*.config\"");
                break;
            case "cradle":      // download cradle that only fetches this server's own start page (114286)
                Run("powershell.exe", "-NoProfile -c \"(New-Object Net.WebClient).DownloadFile('http://localhost/iisstart.htm','" + Cradle + "')\"");
                break;
            case "dropmarker":  // inert file with a published web shell naming pattern (114291)
                // Split so the ASP.NET parser does not read it as a server comment.
                File.WriteAllText(ShellPath(), "<" + "%-- NemesIIS lab marker. Inert, contains no code. --%" + ">");
                break;
            case "cleanup":
                foreach (var f in new[] { Marker, Cradle, ShellPath() }) { if (File.Exists(f)) File.Delete(f); }
                break;
            default:
                Response.StatusCode = 400;
                Response.Write("step must be one of: whoami, marker, machinekey, cradle, dropmarker, cleanup");
                return;
        }
        Response.Write("ok " + Request.QueryString["step"]);
    }
</script>
