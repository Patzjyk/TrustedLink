import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.utils.Utils;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import java.nio.file.*;

public class Check {
  public static void main(String[] a) throws Exception {
    SignedDocumentValidator v = SignedDocumentValidator.fromDocument(new FileDocument(a[0]));
    CommonCertificateVerifier cv = new CommonCertificateVerifier();
    if (a.length > 1) {
      CommonTrustedCertificateSource ts = new CommonTrustedCertificateSource();
      ts.addCertificate(DSSUtils.loadCertificate(Files.readAllBytes(Path.of(a[1]))));
      cv.setTrustedCertSources(ts);
    }
    cv.setCheckRevocationForUntrustedChains(false);
    v.setCertificateVerifier(cv);
    Reports r = v.validateDocument();
    SimpleReport s = r.getSimpleReport();
    for (String id : s.getSignatureIdList()) {
      System.out.println("validator=" + v.getClass().getSimpleName());
      System.out.println("format=" + s.getSignatureFormat(id));
      System.out.println("indication=" + s.getIndication(id) + " sub=" + s.getSubIndication(id));
      System.out.println("signingTime=" + s.getSigningTime(id) + " bestSignatureTime=" + s.getBestSignatureTime(id));
      s.getAdESValidationErrors(id).forEach(m -> System.out.println("E: " + m.getValue())); s.getAdESValidationWarnings(id).forEach(m -> System.out.println("W: " + m.getValue())); s.getAdESValidationInfo(id).forEach(m -> System.out.println("I: " + m.getValue()));
    }
    Files.writeString(Path.of(a[0] + ".diag.xml"), r.getXmlDiagnosticData());
  }
}
