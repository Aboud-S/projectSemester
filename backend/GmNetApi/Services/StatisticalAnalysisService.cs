using System;
using System.Collections.Generic;
using System.Linq;
namespace GmNetApi.Services;

public class StatisticalAnalysisService {

    public double CalculateShannonEntropy(byte[] data) {

        if (data == null || data.Length == 0) return 0.0;
        var byteCounts = new Dictionary<byte, int>();

        foreach (var b in data) {
            if (!byteCounts.ContainsKey(b)) { byteCounts[b] = 0; }
            byteCounts[b]++;
        }

        double entropy = 0.0;
        int dataLength = data.Length;

        foreach (var count in byteCounts.Values) {
            double probability = (double)count / dataLength;
            entropy -= probability * Math.Log(probability, 2);
        }

        return entropy;
    }

    public Dictionary<byte, int> GetByteFrequencyDistribution(byte[] data) {
        if (data == null) return new Dictionary<byte, int>();
        return data.GroupBy(b => b).ToDictionary(g => g.Key, g => g.Count());
    }

}
