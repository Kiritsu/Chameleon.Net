using System.Collections.Frozen;
using System.Globalization;

namespace Chameleon.Net.Http;

/// <summary>Finds the registrable domain of a host (example.co.uk for www.example.co.uk), which decides what is the same site, with rules in
/// the Public Suffix List's format. A suffix without a rule counts as a public suffix one label long, as the list says.</summary>
internal sealed class PublicSuffixes
{
    // Not the whole list: some 10,000 rules that change every week, for a header that only goes wrong between two sites under the same
    // unlisted suffix. These are the common ones, each checked against the list.
    private const string CommonRules =
        """
        *.ck !www.ck *.bd *.np *.mm *.kh *.er *.fk *.jm *.pg
        co.uk org.uk me.uk ltd.uk plc.uk net.uk ac.uk gov.uk nhs.uk police.uk *.sch.uk
        co.jp ne.jp or.jp ac.jp ad.jp ed.jp go.jp gr.jp lg.jp
        com.au net.au org.au edu.au gov.au id.au asn.au
        co.nz net.nz org.nz ac.nz govt.nz geek.nz gen.nz iwi.nz kiwi.nz maori.nz school.nz health.nz mil.nz cri.nz
        parliament.nz
        com.br net.br org.br gov.br edu.br art.br blog.br eco.br ind.br inf.br jus.br leg.br mil.br adv.br eng.br med.br tv.br
        com.cn net.cn org.cn gov.cn edu.cn ac.cn mil.cn
        com.tw net.tw org.tw edu.tw gov.tw idv.tw
        com.hk net.hk org.hk edu.hk gov.hk idv.hk
        com.sg net.sg org.sg edu.sg gov.sg
        com.my net.my org.my edu.my gov.my
        co.in net.in org.in firm.in gen.in ind.in ac.in edu.in res.in gov.in nic.in mil.in
        co.id or.id go.id ac.id sch.id web.id net.id mil.id my.id
        co.kr or.kr ne.kr re.kr pe.kr go.kr ac.kr
        co.th or.th go.th ac.th in.th net.th
        com.vn net.vn org.vn edu.vn gov.vn
        com.ph net.ph org.ph edu.ph gov.ph
        com.pk net.pk org.pk edu.pk gov.pk
        co.za org.za net.za gov.za ac.za web.za
        com.ng org.ng gov.ng edu.ng net.ng
        co.ke or.ke go.ke ac.ke
        com.gh gov.gh edu.gh org.gh
        com.eg gov.eg edu.eg org.eg net.eg
        co.ma gov.ma ac.ma org.ma net.ma
        com.sa gov.sa edu.sa org.sa net.sa
        co.ae gov.ae ac.ae org.ae net.ae
        com.qa gov.qa edu.qa org.qa
        co.il org.il net.il ac.il gov.il muni.il
        com.tr net.tr org.tr edu.tr gov.tr gen.tr web.tr k12.tr bel.tr
        com.mx net.mx org.mx gob.mx edu.mx
        com.ar net.ar org.ar gob.ar gov.ar edu.ar int.ar
        com.co net.co org.co gov.co edu.co nom.co
        com.pe net.pe org.pe gob.pe edu.pe
        com.ve net.ve org.ve gob.ve co.ve
        com.ec net.ec org.ec gob.ec edu.ec
        com.uy net.uy org.uy gub.uy edu.uy
        com.py org.py gov.py com.bo gob.bo org.bo com.gt gob.gt org.gt co.cr go.cr ac.cr com.pa gob.pa com.do gob.do com.sv
        gob.sv
        com.ua net.ua org.ua edu.ua gov.ua in.ua kiev.ua kyiv.ua lviv.ua od.ua kharkov.ua
        com.pl net.pl org.pl edu.pl gov.pl info.pl waw.pl biz.pl
        com.gr edu.gr net.gr org.gr gov.gr
        com.pt edu.pt org.pt gov.pt
        com.es nom.es org.es gob.es edu.es
        asso.fr com.fr gouv.fr nom.fr
        gov.it edu.it
        com.ro org.ro info.ro
        co.hu org.hu info.hu
        co.at or.at ac.at gv.at
        co.rs org.rs edu.rs ac.rs gov.rs
        com.hr com.cy gov.cy ac.cy com.mt com.kz org.kz gov.kz edu.kz co.uz com.lb com.jo com.kw com.bh com.om com.lk com.mo
        com.ge
        github.io githubusercontent.com gitlab.io pages.dev workers.dev vercel.app vercel.dev now.sh netlify.app herokuapp.com
        web.app firebaseapp.com appspot.com cloudfunctions.net translate.goog blogspot.com *.run.app
        s3.amazonaws.com cloudfront.net elasticbeanstalk.com *.compute.amazonaws.com *.elb.amazonaws.com amplifyapp.com
        azurewebsites.net azurestaticapps.net cloudapp.net trafficmanager.net blob.core.windows.net azureedge.net azurefd.net
        onrender.com fly.dev glitch.me repl.co replit.app replit.dev deno.dev ngrok.io ngrok.app ngrok-free.app readthedocs.io
        myshopify.com wixsite.com webflow.io framer.app framer.website notion.site bubbleapps.io streamlit.app hf.space
        lovable.app altervista.org duckdns.org dyndns.org no-ip.org ddns.net uk.com us.com eu.com de.com gb.net co.com
        square.site ondigitalocean.app *.digitaloceanspaces.com
        """;

    private readonly FrozenSet<string> _suffixes;
    private readonly FrozenSet<string> _wildcards;
    private readonly FrozenSet<string> _exceptions;

    /// <param name="rules">One per entry, comments and blank lines allowed.</param>
    public PublicSuffixes(IEnumerable<string> rules)
    {
        // A rule ends at the first white space.
        var names = rules.Select(static rule => rule.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "")
            .Where(static rule => rule.Length > 0 && !rule.StartsWith("//", StringComparison.Ordinal))
            .ToList();
        _suffixes = Names(names.Where(static rule => rule[0] is not ('!' or '*')));
        _wildcards = Names(names.Where(static rule => rule.StartsWith("*.", StringComparison.Ordinal)).Select(static rule => rule[2..]));
        _exceptions = Names(names.Where(static rule => rule[0] == '!').Select(static rule => rule[1..]));
    }

    public static PublicSuffixes Default { get; } = new(CommonRules.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    /// <summary>Same scheme (sites are "schemeful") and same registrable domain, or the same host when it has none (IP addresses, localhost).
    /// Ports don't matter.</summary>
    public bool SameSite(Uri a, Uri b)
    {
        if (a.Scheme != b.Scheme)
        {
            return false;
        }

        var (first, second) = (Host(a), Host(b));
        return first == second || (RegistrableDomain(a) is { } domain && domain == RegistrableDomain(b));
    }

    /// <returns>Null for IP addresses and for hosts that are a public suffix themselves.</returns>
    public string? RegistrableDomain(Uri uri)
    {
        if (uri.HostNameType != UriHostNameType.Dns)
        {
            return null;
        }

        // Longest suffix first; the longest matching rule prevails, and exceptions over all.
        string? parent = null;
        for (var suffix = Host(uri); ;)
        {
            if (_exceptions.Contains(suffix))
            {
                return suffix;
            }

            var dot = suffix.IndexOf('.', StringComparison.Ordinal);
            if (dot < 0 || _suffixes.Contains(suffix) || _wildcards.Contains(suffix[(dot + 1)..]))
            {
                return parent;
            }

            parent = suffix;
            suffix = suffix[(dot + 1)..];
        }
    }

    private static string Host(Uri uri) => uri.IdnHost.ToLowerInvariant().TrimEnd('.');

    /// <summary>The list has internationalized suffixes in Unicode; hosts are compared in punycode.</summary>
    private static FrozenSet<string> Names(IEnumerable<string> names)
    {
        var idn = new IdnMapping();
        return names.Select(name => name.All(char.IsAscii) ? name.ToLowerInvariant() : idn.GetAscii(name)).ToFrozenSet();
    }
}
