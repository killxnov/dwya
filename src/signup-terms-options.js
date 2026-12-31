/* UX only. Require a reviewed document version from the deployed build and exact server match. */
const VERSION=/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
export function signupTermsVersion(data,legalPublic){
 if(data?.registration!==true||typeof data.termsVersion!=='string'||!VERSION.test(data.termsVersion)||legalPublic?.policyVersion!==data.termsVersion)return null;
 return data.termsVersion;
}
