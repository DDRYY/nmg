using NMG.Templates;
using NMG.Shells;
using Microsoft.CodeAnalysis.CSharp;
using Xunit;

namespace NMG.Tests;

public class RouteTemplateTests
{
    [Fact]
    public void RouteTemplate_Renders_WithoutPlaceholders()
    {
        string source = RouteTemplate.Source
            .Replace("{{NAMESPACE}}", "Test.NS")
            .Replace("{{CLASSNAME}}", "RouteCls42")
            .Replace("{{MEMBERS}}", "public string password = \"test\";")
            .Replace("{{TRIGGER_BLOCK}}", "// trigger")
            .Replace("{{RANDOM_STRING}}", "// random");
        Assert.DoesNotContain("{{", source);
    }

    [Fact]
    public void RouteTemplate_ParsesAsValidCSharp()
    {
        string source = RouteTemplate.Source
            .Replace("{{NAMESPACE}}", "Test.NS")
            .Replace("{{CLASSNAME}}", "RouteCls42")
            .Replace("{{MEMBERS}}", "public string password = \"test\";")
            .Replace("{{TRIGGER_BLOCK}}", "System.Diagnostics.Debug.WriteLine(\"ok\");")
            .Replace("{{RANDOM_STRING}}", "public static string RS(int n) { return n.ToString(); }");
        var tree = CSharpSyntaxTree.ParseText(source, new CSharpParseOptions(LanguageVersion.CSharp2));
        var errors = tree.GetDiagnostics()
            .Where(d => d.Severity == Microsoft.CodeAnalysis.DiagnosticSeverity.Error).ToList();
        Assert.Empty(errors);
    }

    [Fact]
    public void RouteTemplate_InsertsAtPositionZero()
    {
        Assert.Contains("Insert(0,", RouteTemplate.Source);
    }
}

public class HttpListenerTemplateTests
{
    [Fact]
    public void HttpListenerTemplate_Renders_WithoutPlaceholders()
    {
        string source = HttpListenerTemplate.Source
            .Replace("{{NAMESPACE}}", "Test.NS")
            .Replace("{{CLASSNAME}}", "HLCls42")
            .Replace("{{MEMBERS}}", "public string password = \"test\";")
            .Replace("{{TRIGGER_BLOCK}}", "// trigger")
            .Replace("{{RANDOM_STRING}}", "// random")
            .Replace("{{LISTENER_URL}}", "http://*:8080/cmd/");
        Assert.DoesNotContain("{{", source);
    }

    [Fact]
    public void HttpListenerTemplate_NoVarKeyword()
    {
        // C# 2.0 compatibility: no implicit typing
        Assert.DoesNotContain("var ", HttpListenerTemplate.Source);
    }

    [Fact]
    public void HttpListenerTemplate_CreatesThread()
    {
        Assert.Contains("new Thread", HttpListenerTemplate.Source);
        Assert.Contains("HttpListener", HttpListenerTemplate.Source);
    }
}

public class BehinderTemplateTests
{
    [Fact]
    public void BehinderTrigger_UsesRawInputStream()
    {
        Assert.Contains("InputStream", BehinderNet.TriggerBlock);
        Assert.DoesNotContain("www-form", BehinderNet.TriggerBlock);
    }

    [Fact]
    public void BehinderTrigger_UsesMD5KeyBytes()
    {
        Assert.Contains("MD5CryptoServiceProvider", BehinderNet.TriggerBlock);
        Assert.Contains("Array.Copy", BehinderNet.TriggerBlock);
    }

    [Fact]
    public void BehinderTrigger_Base64WrappedAes()
    {
        // Behinder aspx (TransProtocol id=28 default_aes):
        // request body is Base64(AES-128-ECB/PKCS7(...)), not raw ciphertext.
        Assert.Contains("FromBase64String", BehinderNet.TriggerBlock);
        Assert.Contains("Encoding.UTF8.GetBytes", BehinderNet.TriggerBlock);
        Assert.Contains("CipherMode.ECB", BehinderNet.TriggerBlock);
    }

    [Fact]
    public void BehinderTrigger_InstantiatesPayloadTypeU()
    {
        // The Behinder payload DLLs (Echo.dll, Cmd.dll, ...) expose type "U".
        Assert.Contains("CreateInstance(\"U\")", BehinderNet.TriggerBlock);
    }

    [Fact]
    public void BehinderMembers_NoKeyField()
    {
        // Behinder derives key from password alone, no separate key field
        Assert.DoesNotContain("public string key", BehinderNet.MembersBlock);
    }
}

public class BehinderPageTemplateTests
{
    private static string Render(string pass = "\"testpass\"", string key = "\"0123456789abcdef\"")
    {
        string pageB64 = "\"" + Convert.ToBase64String(
            System.Text.Encoding.UTF8.GetBytes(BehinderPageTemplate.PageSource.Replace("{{KEY}}", key))) + "\"";
        return BehinderPageTemplate.RegistrarSource
            .Replace("{{NAMESPACE}}", "Test.NS")
            .Replace("{{CLASSNAME}}", "ShellProvider42")
            .Replace("{{PASSWORD}}", pass)
            .Replace("{{KEY}}", key)
            .Replace("{{VIRTUAL_PATH}}", "\"/App_Data/Cache42\"")
            .Replace("{{PAGE_B64}}", pageB64);
    }

    [Fact]
    public void Registrar_Renders_WithoutPlaceholders()
    {
        Assert.DoesNotContain("{{", Render());
    }

    [Fact]
    public void Registrar_ParsesAsValidCSharp()
    {
        var tree = CSharpSyntaxTree.ParseText(Render(), new CSharpParseOptions(LanguageVersion.CSharp2));
        var errors = tree.GetDiagnostics()
            .Where(d => d.Severity == Microsoft.CodeAnalysis.DiagnosticSeverity.Error).ToList();
        Assert.Empty(errors);
    }

    [Fact]
    public void Registrar_ProvidesEncryptAndDecrypt()
    {
        // The Behinder payload DLL reflects these off the hosting page.
        string source = Render();
        Assert.Contains("public static byte[] Decrypt(byte[]", source);
        Assert.Contains("public static byte[] Encrypt(byte[]", source);
    }

    [Fact]
    public void Page_DeclaresEncryptAndDecrypt_ForPayloadReflection()
    {
        Assert.Contains("private byte[] Decrypt(byte[]", BehinderPageTemplate.PageSource);
        Assert.Contains("private byte[] Encrypt(byte[]", BehinderPageTemplate.PageSource);
    }

    [Fact]
    public void Page_UsesDefaultAesAndSessionKey()
    {
        // ASPX Behinder: "U" re-decrypts the body with the AES key stored in Session[0],
        // so the page must record the winning key there (page uses SESSION_KEY="bkey").
        Assert.Contains("CipherMode.ECB", BehinderPageTemplate.PageSource);
        Assert.Contains("FromBase64String", BehinderPageTemplate.PageSource);
        Assert.Contains("Session[SESSION_KEY]", BehinderPageTemplate.PageSource);
        Assert.Contains("CreateInstance(\"U\")", BehinderPageTemplate.PageSource);
    }

    [Fact]
    public void Page_SupportsLegacyCbcRawWire()
    {
        // The Behinder GUI's default ("默认") mode is the legacy protocol:
        // raw AES-CBC/PKCS7 with IV=key and NO Base64. Without it the GUI shows
        // "解密错误, HTTP 响应值为: 200".
        Assert.Contains("CipherMode.CBC", BehinderPageTemplate.PageSource);
        Assert.Contains("CbcDecrypt", BehinderPageTemplate.PageSource);
    }

    [Fact]
    public void Page_AcceptsBothBehinderKeys()
    {
        // Clients differ: default_aes (id=28) hardcodes "rebeyond", customized protocols
        // use md5(password)[0:16]. The page must accept either, or custom passwords fail.
        string page = BehinderPageTemplate.PageSource.Replace("{{KEY}}", "\"8b40710f1971c618\"");
        Assert.Contains("8b40710f1971c618", page);
        Assert.Contains("e45e329feb5d925b", page);
    }

    [Fact]
    public void Page_RenderCompilesAsCSharp()
    {
        // Regression: {{KEY}} substitutes a *quoted* literal, so the template must not wrap
        // it in quotes again ("{{KEY}}" would render as ""8b40...""). Compile the rendered
        // <script runat="server"> body to catch exactly that class of error.
        string page = BehinderPageTemplate.PageSource.Replace("{{KEY}}", "\"8b40710f1971c618\"");
        var m = System.Text.RegularExpressions.Regex.Match(
            page, @"<script runat=""server"">(.*?)</script>", System.Text.RegularExpressions.RegexOptions.Singleline);
        Assert.True(m.Success, "page must contain a runat=server script block");

        string code = "using System;\nusing System.Text;\npublic class PageBody {\n" + m.Groups[1].Value + "\n}";
        var tree = CSharpSyntaxTree.ParseText(code, new CSharpParseOptions(LanguageVersion.CSharp2));
        var errors = tree.GetDiagnostics()
            .Where(d => d.Severity == Microsoft.CodeAnalysis.DiagnosticSeverity.Error).ToList();
        Assert.True(errors.Count == 0,
            "rendered page body has parse errors: " + string.Join("; ", errors.Select(e => e.GetMessage())));
    }
}

public class BehinderRouteTemplateTests
{
    private static string Render()
    {
        return BehinderRouteTemplate.Source
            .Replace("{{NAMESPACE}}", "Test.NS")
            .Replace("{{CLASSNAME}}", "RouteShell42")
            .Replace("{{PASSWORD}}", "\"testpass\"")
            .Replace("{{KEY}}", "\"0123456789abcdef\"")
            .Replace("{{MARKER}}", "\"/rt42\"");
    }

    [Fact]
    public void Route_Renders_WithoutPlaceholders()
    {
        Assert.DoesNotContain("{{", Render());
    }

    [Fact]
    public void Route_RenderCompilesAsCSharp()
    {
        // Catches quote-wrapping mistakes around {{KEY}} / {{MARKER}}, same class of bug
        // the VPP page template had.
        var tree = CSharpSyntaxTree.ParseText(Render(), new CSharpParseOptions(LanguageVersion.CSharp2));
        var errors = tree.GetDiagnostics()
            .Where(d => d.Severity == Microsoft.CodeAnalysis.DiagnosticSeverity.Error).ToList();
        Assert.True(errors.Count == 0,
            "route template has parse errors: " + string.Join("; ", errors.Select(e => e.GetMessage())));
    }

    [Fact]
    public void Route_IsRouteBaseWithHandler()
    {
        string s = Render();
        Assert.Contains(": RouteBase", s);
        Assert.Contains("IRouteHandler", s);
        Assert.Contains("IRequiresSessionState", s);   // U reads the key from Session[0]
    }

    [Fact]
    public void Route_HostsUInAPage_ButDoesNotCompileOne()
    {
        // U.fillRequest casts its host to System.Web.UI.Page, so a Page must be supplied;
        // it is constructed directly (not via BuildManager) — that is what avoids caching.
        string s = Render();
        Assert.Contains(": System.Web.UI.Page", s);
        Assert.Contains("new ShellPage()", s);
        Assert.Contains("HttpContext.Current = null", s);   // Page ctor must not resolve a tree
    }

    [Fact]
    public void Route_SupportsBothWireFormats()
    {
        string s = Render();
        Assert.Contains("CipherMode.CBC", s);            // legacy GUI default
        Assert.Contains("CipherMode.ECB", s);            // default_aes id=28
        Assert.Contains("FromBase64String", s);
    }
}
