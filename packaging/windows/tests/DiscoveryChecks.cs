using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.IO;

public static class DiscoveryChecks {
    static void Require(bool value){
        if(!value)throw new Exception("Discovery test failed");
    }
    public static void Check(string url){
        Require(AgentLink.TrustedRegion("https://west.zentryc.com/zt-cloud/v1"));
        foreach(var bad in new[]{"http://west.zentryc.com/zt-cloud/v1",
          "https://west.zentryc.com.example.org/zt-cloud/v1","https://west.zentryc.com/zt-cloud/v1?forward=1"})
            Require(!AgentLink.TrustedRegion(bad));
        var work=new List<Task<AgentLink.PathChoice>>();
        work.Add(Task.FromResult<AgentLink.PathChoice>(null));
        work.Add(Task.FromResult(new AgentLink.PathChoice("east","nat")));
        var best=AgentLink.FirstVerified(work).GetAwaiter().GetResult();
        Require(best.Directory=="east");
        try{
            AgentLink.FirstVerified(work).GetAwaiter().GetResult();
            throw new Exception("unverified fallback");
        }catch(IOException){}
        try{
            AgentLink.OpenDirect("https://127.0.0.1:9443").GetAwaiter().GetResult();
            throw new Exception("management port accepted");
        }catch(InvalidDataException){}
        const string good="https://8.8.8.8:8443";
        Require(AgentLink.PublicCandidate(good)==good);
        foreach(var bad in new[]{null,"","https://8.8.8.8:9443","https://169.254.169.254:8443",
            "https://127.0.0.1:8443","https://10.0.0.1:8443","https://100.64.0.1:8443",
            good+"/admin","https://untrusted.invalid:8443","https://2130706433:8443"})
            Require(AgentLink.PublicCandidate(bad)==null);
        // The adapter transports opaque bytes. Run the Rust device_channel
        // example separately for the hybrid key exchange and certificate pin.
        if(!String.IsNullOrEmpty(url))
            using(var client=AgentLink.OpenDirect(url).GetAwaiter().GetResult())
                Require(client.Connected);
    }
}
