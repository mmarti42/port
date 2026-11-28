package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider;
import org.apache.ranger.plugin.model.RangerServiceDef.RangerContextEnricherDef;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.Assert.assertEquals;

/** Executes the actual stock local Geo provider against shared lookup fixtures. */
public final class GeolocationOracle {
    private static final Gson JSON=new Gson();
    private static final String CLASS="org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider";

    @Test
    public void localLookupAndReload() throws Exception {
        JsonObject fixture=JSON.fromJson(Files.readString(Path.of("/fixtures/contextenricher/geolocation_cases.json")),JsonObject.class);
        List<RangerFileBasedGeolocationProvider> stock=new ArrayList<>();
        for (JsonElement definition:fixture.getAsJsonArray("definitions")) stock.add(provider(definition.getAsJsonObject()));
        int count=0;
        for (JsonElement element:fixture.getAsJsonArray("cases")) {
            JsonObject test=element.getAsJsonObject();
            Map<String,String> expected=new TreeMap<>();
            for (String prefix:List.of("FORMAT_LONG_","FORMAT_DOT_")) for (Map.Entry<String,JsonElement> attr:test.getAsJsonObject("attributes").entrySet()) expected.put("LOCATION_"+prefix+attr.getKey(),attr.getValue().getAsString());
            assertEquals(test.get("ip").getAsString(),expected,enrich(stock,test.get("ip").getAsString()));
            count++;
        }
        for (JsonElement element:fixture.getAsJsonArray("customData")) {
            JsonObject dataset=element.getAsJsonObject();
            Path path=Files.createTempFile("ranger-geolocation-",".csv");
            try {
                Files.writeString(path,dataset.get("data").getAsString());
                JsonObject definition=definition(path,true);
                definition.getAsJsonObject("enricherOptions").addProperty("IPInDotFormat",dataset.get("dot").getAsString());
                RangerFileBasedGeolocationProvider p=provider(definition);
                for (JsonElement testElement:dataset.getAsJsonArray("cases")) {
                    JsonObject test=testElement.getAsJsonObject();
                    Map<String,String> expected=new TreeMap<>();
                    for (Map.Entry<String,JsonElement> attr:test.getAsJsonObject("attributes").entrySet()) expected.put("LOCATION_"+attr.getKey(),attr.getValue().getAsString());
                    assertEquals(dataset.get("name")+" "+test.get("ip"),expected,enrich(List.of(p),test.get("ip").getAsString()));
                    count++;
                }
            } finally { Files.deleteIfExists(path); }
        }
        Path path=Files.createTempFile("ranger-geolocation-reload-",".csv");
        try {
            Files.writeString(path,"FROM,TO,CODE\n1.0.0.0,1.0.0.255,OLD\n");
            RangerFileBasedGeolocationProvider old=provider(definition(path,false));
            Files.writeString(path,"FROM,TO,CODE\n1.0.0.0,1.0.0.255,NEW\n");
            assertEquals(Map.of("LOCATION_CODE","OLD"),enrich(List.of(provider(definition(path,false))),"1.0.0.1"));count++;
            RangerFileBasedGeolocationProvider current=provider(definition(path,true));
            assertEquals(Map.of("LOCATION_CODE","NEW"),enrich(List.of(current),"1.0.0.1"));count++;
            assertEquals(Map.of("LOCATION_CODE","OLD"),enrich(List.of(old),"1.0.0.1"));count++;
            Files.writeString(path,"INVALID_METADATA\n");
            assertEquals(Map.of("LOCATION_CODE","NEW"),enrich(List.of(provider(definition(path,true))),"1.0.0.1"));count++;
            Files.delete(path);
            assertEquals(Map.of("LOCATION_CODE","NEW"),enrich(List.of(provider(definition(path,true))),"1.0.0.1"));count++;
        } finally { Files.deleteIfExists(path); }
        System.out.println("GEOLOCATION_PARITY "+count+" lookup/reload observations passed");
    }

    private static JsonObject definition(Path path,boolean force) {
        JsonObject ret=new JsonObject();ret.addProperty("enricher",CLASS);
        JsonObject options=new JsonObject();options.addProperty("FilePath",path.toString());options.addProperty("ForceRead",Boolean.toString(force));ret.add("enricherOptions",options);return ret;
    }
    private static RangerFileBasedGeolocationProvider provider(JsonObject definition) {
        RangerFileBasedGeolocationProvider ret=new RangerFileBasedGeolocationProvider();
        ret.setEnricherDef(JSON.fromJson(definition,RangerContextEnricherDef.class));ret.init();return ret;
    }
    private static Map<String,String> enrich(List<RangerFileBasedGeolocationProvider> providers,String ip) {
        RangerAccessRequestImpl request=new RangerAccessRequestImpl();request.setClientIPAddress(ip);
        for (RangerFileBasedGeolocationProvider provider:providers) provider.enrich(request);
        Map<String,String> ret=new TreeMap<>();
        for (Map.Entry<String,Object> entry:request.getContext().entrySet()) if(entry.getKey().startsWith("LOCATION_")) ret.put(entry.getKey(),String.valueOf(entry.getValue()));
        return ret;
    }
}
