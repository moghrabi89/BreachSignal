"use strict";
(function(){
  var KEY="breachsignal_api_key";
  var requestSeq=0;
  var runs=[];
  var selectedRun="";
  function byId(id){return document.getElementById(id);}
  function key(){try{return window.sessionStorage.getItem(KEY)||"";}catch(error){return "";}}
  function node(tag,className,text){
    var element=document.createElement(tag);
    if(className)element.className=className;
    if(text!==undefined&&text!==null)element.textContent=String(text);
    return element;
  }
  function clear(element){while(element&&element.firstChild)element.removeChild(element.firstChild);}
  function fmtNumber(value){var n=Number(value);return new Intl.NumberFormat("en-US").format(Number.isFinite(n)?n:0);}
  function fmtTime(value){
    if(!value)return "—";
    var date=new Date(value);
    if(Number.isNaN(date.getTime()))return String(value);
    return new Intl.DateTimeFormat("ar-JO",{dateStyle:"medium",timeStyle:"short"}).format(date);
  }
  function statusLabel(value){
    var labels={
      CREATED:"تم الإنشاء",RUNNING:"قيد التشغيل",COMPLETED:"مكتملة",FAILED:"فشلت",SATURATED:"وصلت إلى التشبع",
      OPEN:"مفتوحة",SUPPORTED:"مدعومة",WEAKENED:"أضعفها الدليل",CONTRADICTED:"تعارضها أدلة",CONFIRMED:"مؤكدة بالأدلة",REJECTED:"مرفوضة",
      SELECTED:"مختار",SKIPPED:"متخطى",BLOCKED:"محجوب بالسياسة",DEFERRED:"مؤجل",
      EXECUTED_YIELD:"نُفّذ وأنتج دليلاً",EXECUTED_NO_YIELD:"نُفّذ دون دليل جديد",SKIPPED_DUPLICATE:"تخطي لتكرار الإجراء",BLOCKED_SCOPE:"محجوب خارج النطاق",
      COMPLETE:"مكتمل",PARTIAL:"جزئي",LIMIT_REACHED:"بلغ الحد الأقصى",NOT_MAPPED:"غير مستكشف بعد",
      PASS:"مطابق للفحص",OBSERVED:"مرصود",CONFIRMED_ABSENT:"مؤكد الغياب",NOT_APPLICABLE:"غير منطبق",
      QUERY_FAILED:"فشل الاستعلام",OBSERVED_NOT_DOCUMENTED:"مرصود غير موثق",
      ACCESS_DENIED_ENFORCED:"حظر الوصول مفروض (مصرح)",UNAUTHORIZED_OBJECT_ACCESS:"وصول غير مصرح لكائن (BOLA)",
      UNAUTHORIZED_FUNCTION_ACCESS:"تنفيذ غير مصرح لوظيفة (BFLA)",MUTATION_BLOCKED:"حجب التعديل بالسياسة",
      CONFIRMED_ALIGNED:"مطابق للتفويض المصرح",CONFIRMED_VIOLATION:"انتهاك تفويض مؤكد",INCONCLUSIVE:"غير حاسم"
    };
    return labels[String(value||"").toUpperCase()]||String(value||"—");
  }
  function actionLabel(value){
    var labels={
      SURFACE_RECHECK:"إعادة فحص السطح",DNS_RECHECK:"إعادة فحص DNS",BOUNDED_DNS_RETRY:"إعادة محاولة DNS محدودة",
      EXTERNAL_SCAN_RECHECK:"إعادة فحص خارجي",SATURATION_REVIEW:"مراجعة التشبع",
      MAP_APPLICATION:"استكشاف بنية وتطبيق الويب",
      VALIDATE_POSTURE:"التحقق من الوضع الأمني للتطبيق",
      VALIDATE_API_CONTRACT:"التحقق من عقد ومواصفة API",
      BUILD_AUTHORIZATION_MATRIX:"بناء مصفوفة التفويض",
      VALIDATE_OBJECT_AUTHORIZATION:"التحقق من تفويض الكائنات (BOLA)",
      VALIDATE_FUNCTION_AUTHORIZATION:"التحقق من تفويض الوظائف (BFLA)",
      VALIDATE_API_AUTH_DECLARATION:"التحقق من إعلانات المصادقة",
      MAP_AUTHENTICATED_SURFACE:"استكشاف أسطح ومسارات التطبيق المصادق عليها",
      COMPARE_ROLE_VISIBILITY:"مقارنة الرؤية والصلاحيات بين الأدوار",
      VALIDATE_SESSION_BOUNDARY:"التحقق من حدود الجلسة والإبطال بعد الخروج",
      VALIDATE_STATE_TRANSITION:"التحقق من حدود الانتقال بين حالات سير العمل",
      VALIDATE_CSRF_BOUNDARY:"التحقق من دفاعات CSRF وتصنيف الكوكيز",
      RETEST_AUTHENTICATED_DELTA:"إعادة التحقق المستهدف للتغيير المصادق عليه",
      HTTP_PROBE:"فحص اتصال HTTP",
      SCHEMA_FETCH:"جلب مواصفة API"
    };
    return labels[String(value||"").toUpperCase()]||String(value||"—");
  }
  function hypothesisLabel(value){
    var labels={
      NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW:"نطاق فرعي جديد يحتاج مراجعة السطح",
      TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT:"تقنية مكشوفة تحتاج سياقاً إضافياً",
      DNS_HYGIENE_GAP:"فجوة محتملة في نظافة DNS",
      EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION:"إشارة فحص خارجي تحتاج ربطاً",
      SURFACE_CHANGE_REQUIRES_RETEST:"تغير في السطح يحتاج إعادة تحقق",
      APPLICATION_SURFACE_UNKNOWN:"بنية التطبيق غير مستكشفة بعد",
      APPLICATION_MAPPING_STALE:"خريطة التطبيق قديمة وتحتاج تحديثاً",
      UNDOCUMENTED_API_SURFACE_REQUIRES_REVIEW:"واجهات API غير موثقة تحتاج مراجعة",
      API_CONTRACT_UNVERIFIED:"عقد API يحتاج تحققاً وقراءة للمواصفة",
      OBJECT_AUTHORIZATION_REQUIRES_VALIDATION:"تفويض الكائنات يحتاج تحققاً تفاضلياً (BOLA)",
      FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION:"تفويض الوظائف يحتاج تحققاً من الصلاحيات (BFLA)",
      AUTH_CONTEXT_MISMATCH:"سياق المصادقة لا يطابق الدور المصرح به",
      ROLE_BOUNDARY_REQUIRES_VALIDATION:"حدود الأدوار بحاجة إلى فحص تحقق",
      API_AUTH_DECLARATION_MISMATCH:"إعلان المصادقة يتعارض مع الاستجابة المرصودة",
      ROLE_VISIBILITY_REQUIRES_VALIDATION:"رؤية الأدوار للمسار تحتاج تحققاً تفاضلياً",
      SESSION_BOUNDARY_REQUIRES_VALIDATION:"حدود الجلسة وإبطال الرمز تتطلب تحققاً",
      WORKFLOW_TRANSITION_REQUIRES_VALIDATION:"الانتقال بين حالات سير العمل يحتاج تحققاً",
      CSRF_BOUNDARY_REQUIRES_VALIDATION:"دفاعات CSRF وتصنيف الكوكيز تتطلب تحققاً",
      STATE_DEPENDENT_AUTHORIZATION_REQUIRES_VALIDATION:"التفويض المشروط بحالة سير العمل يتطلب تحققاً",
      AUTHENTICATED_SURFACE_CHANGED:"تغير في السطح المصادق عليه يستدعي إعادة استكشاف"
    };
    return labels[String(value||"").toUpperCase()]||String(value||"—");
  }
  function collectorLabel(value){
    var labels={
      ApplicationMapper:"مستكشف التطبيق (ApplicationMapper)",
      SecurityPostureValidator:"مدقق الوضع الأمني (SecurityPostureValidator)",
      ApiContractValidator:"مدقق عقد API (ApiContractValidator)",
      BolaValidator:"مدقق تفويض الكائنات (BolaValidator)",
      BflaValidator:"مدقق تفويض الوظائف (BflaValidator)",
      TokenObserver:"راصد الرموز والجلسات (TokenObserver)",
      AuthMatrixCollector:"مترجم مصفوفة التفويض (AuthMatrixCollector)",
      AuthenticatedApplicationMapper:"مستكشف التطبيق المصادق (AuthenticatedApplicationMapper)",
      AuthenticatedDifferentialValidator:"مدقق الفروقات بين الأدوار (AuthenticatedDifferentialValidator)",
      BoundaryValidator:"مدقق حدود الجلسات وCSRF والانتقال (BoundaryValidator)",
      CertificateTransparencyCollector:"شفافية الشهادات (CT)",
      DnsResolverCollector:"محلل DNS",
      SurfaceScannerCollector:"فاحص السطح (HTTP/TLS)",
      UrlscanCollector:"Urlscan.io",
      HibpCollector:"Have I Been Pwned (HIBP)"
    };
    return labels[String(value||"")]||String(value||"—");
  }
  function ruleLabel(value){
    var labels={
      TLS_V1_0_V1_1_SUPPORTED:"دعم بروتوكولات TLS القديمة (TLS 1.0/1.1)",
      HSTS_HEADER_MISSING:"غياب ترويسة HSTS للأمان الصارم",
      COOKIES_MISSING_SECURE_HTTPONLY:"كوكيز تفتقر إلى خصائص Secure / HttpOnly",
      CORS_WILDCARD_ON_AUTHENTICATED_ROUTE:"ترخيص CORS عام (*) على مسار مصادق عليه",
      DEBUG_HTTP_METHODS_ENABLED:"تفعيل أساليب HTTP تصحيحية (TRACE/TRACK)",
      STATUS_PAGE_LEAK:"تسريب صفحات حالة داخلية أو بيئات تشغيل",
      UNDOCUMENTED_API_ENDPOINT:"نقطة نهاية API مرصودة وغير موثقة في المواصفة",
      DEPRECATED_ENDPOINT_EXPOSED:"نقطة نهاية مهملة (Deprecated) معروضة",
      SECURITY_MISSING_ON_OPERATION:"غياب تعريفات الأمان والمصادقة عن العملية",
      WEAK_AUTH_SCHEME:"استخدام مخطط مصادقة ضعيف أو غير مشفر",
      SCHEMA_EXTERNAL_REF_BLOCKED:"حجب مراجع خارجية ($ref) لحماية بيئة التنفيذ",
      BOLA_UNAUTHORIZED_OBJECT_ACCESS:"وصول غير مصرح به لكائن مملوك لمستخدم آخر (BOLA / IDOR)",
      BFLA_UNAUTHORIZED_FUNCTION_ACCESS:"تنفيذ غير مصرح به لوظيفة إدارية مقيدة (BFLA)",
      TOKEN_INSECURE_ALGORITHM_NONE:"استخدام خوارزمية غير آمنة 'none' في توقيع الرمز",
      TOKEN_EXPIRED_JWT:"استخدام رمز جلسة منتهي الصلاحية",
      TOKEN_MISSING_EXPIRATION:"رمز جلسة يفتقر إلى تاريخ انتهاء الصلاحية (exp)",
      TOKEN_EXCESSIVE_LIFETIME:"صلاحية رمز الجلسة تتجاوز الحد الموصى به (> 30 يوماً)",
      COOKIE_MISSING_HTTPONLY:"كوكي الجلسة يفتقر لخاصية HttpOnly ضد هجمات XSS",
      COOKIE_MISSING_SECURE:"كوكي الجلسة يفتقر لخاصية Secure للنقل المشفر",
      GRAPHQL_INTROSPECTION_ENABLED:"استعلامات استكشاف المخطط (Introspection) مفعلة على GraphQL",
      QUERY_FAILED:"تعذر استيفاء الاستعلام بالكامل"
    };
    return labels[String(value||"")]||String(value||"—");
  }
  function validationBadge(status,severity){
    var st=String(status||"").toUpperCase();
    var sev=String(severity||"").toUpperCase();
    var cls="badge";
    if(st==="PASS"||st==="CONFIRMED_ABSENT"||st==="ACCESS_DENIED_ENFORCED"||st==="CONFIRMED_ALIGNED")cls="badge badge-emerald";
    else if(st==="OBSERVED"||st==="OBSERVED_NOT_DOCUMENTED"||st==="UNAUTHORIZED_OBJECT_ACCESS"||st==="UNAUTHORIZED_FUNCTION_ACCESS"||st==="CONFIRMED_VIOLATION"){
      cls=(sev==="CRITICAL"||sev==="HIGH")?"badge badge-crimson":"badge badge-amber";
    }else if(st==="QUERY_FAILED"||st==="BLOCKED"||st==="MUTATION_BLOCKED"||st==="INCONCLUSIVE"){
      cls="badge badge-amber";
    }else if(st==="FAILED"){
      cls="badge badge-crimson";
    }
    else if(st==="OBSERVED"||st==="OBSERVED_NOT_DOCUMENTED"){
      cls=(sev==="CRITICAL"||sev==="HIGH")?"badge badge-crimson":"badge badge-amber";
    }else if(st==="QUERY_FAILED"||st==="BLOCKED"){
      cls="badge badge-amber";
    }else if(st==="FAILED"){
      cls="badge badge-crimson";
    }
    return node("span",cls,statusLabel(st));
  }
  function completenessBadge(status){
    var st=String(status||"UNKNOWN").toUpperCase();
    var cls="badge";
    if(st==="COMPLETE")cls="badge badge-cyan";
    else if(st==="PARTIAL"||st==="LIMIT_REACHED")cls="badge badge-amber";
    else if(st==="FAILED")cls="badge badge-crimson";
    return node("span",cls,statusLabel(st));
  }
  function severityBadge(severity){
    var sev=String(severity||"INFO").toUpperCase();
    var cls="badge";
    if(sev==="CRITICAL"||sev==="HIGH")cls="badge badge-crimson";
    else if(sev==="MEDIUM"||sev==="WARN")cls="badge badge-amber";
    else if(sev==="LOW")cls="badge badge-cyan";
    return node("span",cls,sev);
  }
  function stopLabel(value){
    var labels={
      COMPLETED:"اكتملت الدورة دون حاجة إلى إجراء إضافي.",
      NO_MATERIAL_DELTA:"لم تتغير الأدلة بصورة مادية، لذلك أُغلقت الفروع الزائدة.",
      REPEATED_NO_YIELD:"تكررت إجراءات دون إنتاج دليل جديد، فتم إيقاف الفرع.",
      DUPLICATE_OR_RETRY_SATURATION:"الإجراءات المتبقية مكررة أو بلغت حد إعادة المحاولة.",
      HYPOTHESES_CLOSED:"كل الفرضيات ذات الصلة أصبحت مغلقة.",
      MAX_COLLECTOR_EXECUTIONS:"تم بلوغ الحد الآمن لعدد عمليات الجمع في الدورة.",
      MAX_PLANNER_ITERATIONS:"تم بلوغ الحد الآمن لعدد دورات التخطيط.",
      RUN_TIMEOUT:"توقفت الدورة عند حد الزمن الآمن.",
      CANCELLED:"أُلغيت الدورة قبل استكمال التنفيذ.",
      NO_SELECTED_ACTION:"لم يجد المخطط إجراءً تالياً مبرراً."
    };
    var normalized=String(value||"").toUpperCase();
    if(labels[normalized])return labels[normalized];
    if(normalized.indexOf("FAILED:")===0)return "فشلت الدورة أثناء التنفيذ؛ راجع سجل التدقيق.";
    return String(value||"—");
  }
  function originBadge(value){
    var origin=String(value||"NONE").toUpperCase();
    var className=origin==="LIVE"?"badge badge-live":origin==="SIMULATED"?"badge badge-demo":"badge";
    return node("span",className,origin==="NONE"?"N/A":origin);
  }
  async function api(path){
    var headers={};
    var token=key();
    if(token)headers["X-API-Key"]=token;
    return fetch(path,{headers:headers});
  }
  async function errorText(response){
    try{
      var data=await response.json();
      if(data&&typeof data.detail==="string")return data.detail;
      return "HTTP "+response.status;
    }catch(error){return "HTTP "+response.status;}
  }
  function state(kind,title,detail){
    var container=byId("adaptive-intelligence-content");
    if(!container)return;
    clear(container);
    var box=node("div","adaptive-state "+kind);
    box.appendChild(node("strong","",title));
    if(detail)box.appendChild(node("span","",detail));
    container.appendChild(box);
  }
  function panel(tag,title){
    var section=node("div","cyber-panel adaptive-section");
    var header=node("div","panel-header");
    var group=node("div");
    group.appendChild(node("span","panel-tag",tag));
    group.appendChild(node("h3","",title));
    header.appendChild(group);
    section.appendChild(header);
    return section;
  }
  function badge(text,className){return node("span","badge "+(className||""),text);}
  function summaryCard(label,value,sub){
    var card=node("div","adaptive-summary-card");
    card.appendChild(node("span","",label));
    card.appendChild(node("strong","",value));
    card.appendChild(node("small","",sub));
    return card;
  }
  function table(headers,rows){
    var shell=node("div","table-responsive adaptive-table-shell");
    var tbl=node("table","cyber-table");
    var thead=node("thead");
    var hr=node("tr");
    headers.forEach(function(text){hr.appendChild(node("th","",text));});
    thead.appendChild(hr);tbl.appendChild(thead);
    var tbody=node("tbody");
    rows.forEach(function(cells){
      var tr=node("tr",cells.className||"");
      cells.values.forEach(function(value){
        var td=node("td");
        if(value instanceof Node)td.appendChild(value);else td.textContent=String(value===undefined?"—":value);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);shell.appendChild(tbl);return shell;
  }
  function originCell(item){
    var wrap=node("div","adaptive-origin-cell");
    wrap.appendChild(originBadge(item&&item.provenance?item.provenance.data_origin:"NONE"));
    return wrap;
  }
  function textPair(primary,secondary){
    var wrap=node("div");
    wrap.appendChild(node("strong","",primary||"—"));
    if(secondary)wrap.appendChild(node("small","",secondary));
    return wrap;
  }
  function updateRunSelect(){
    var select=byId("adaptive-run-select");
    if(!select)return;
    clear(select);
    if(!runs.length){select.appendChild(new Option("لا توجد دورات بعد",""));return;}
    runs.forEach(function(item){
      var option=new Option(item.target+" · "+statusLabel(item.status)+" · "+fmtTime(item.created_at),item.id);
      option.selected=item.id===selectedRun;
      select.appendChild(option);
    });
  }
  function render(payload){
    var container=byId("adaptive-intelligence-content");
    if(!container)return;
    clear(container);
    var detail=payload.detail||{};
    var run=detail.run||{};
    var counts=detail.counts||{};
    var delta=detail.material_delta||{};
    var loop=run.provenance&&run.provenance.adaptive_loop_result?run.provenance.adaptive_loop_result:{};
    var rawObservations=payload.observations||[];
    var observations=rawObservations.filter(function(item){return item.observation_type!=="COLLECTOR_RAW";});
    var hypotheses=payload.hypotheses||[];
    var decisions=payload.decisions||[];
    var groups=[
      ["added_entities","كيانات جديدة"],["removed_entities","كيانات اختفت"],["added_relationships","علاقات جديدة"],["removed_relationships","علاقات اختفت"],["added_observations","ملاحظات جديدة"],["removed_observations","ملاحظات اختفت"],["changed_observations","ملاحظات تغيّرت"]
    ];
    var materialCount=groups.reduce(function(sum,item){var list=Array.isArray(delta[item[0]])?delta[item[0]]:[];return sum+list.length;},0);
    var summary=node("div","adaptive-summary-grid");
    summary.appendChild(summaryCard("حالة الدورة",statusLabel(run.status),run.target||"—"));
    summary.appendChild(summaryCard("التغييرات المادية",fmtNumber(materialCount),delta.is_first_run?"أول baseline لهذا الهدف":"مقارنة بالدورة السابقة"));
    summary.appendChild(summaryCard("الأدلة المرصودة",fmtNumber(counts.observations||observations.length),fmtNumber(observations.length)+" ملاحظة قابلة للعرض"));
    summary.appendChild(summaryCard("الفرضيات",fmtNumber(counts.hypotheses||hypotheses.length),"ليست findings مؤكدة تلقائياً"));
    summary.appendChild(summaryCard("قرارات المخطط",fmtNumber(counts.planner_decisions||decisions.length),fmtNumber(loop.collector_executions||0)+" تنفيذ collector"));
    summary.appendChild(summaryCard("سلامة القراءة",detail.integrity_ok?"PASS":"CHECK","SQLite schema v"+fmtNumber(detail.schema_version)));
    container.appendChild(summary);

    // Changes Section
    var changes=panel("WHAT_CHANGED","ما الذي تغيّر؟");
    changes.id="adaptive-material-section";
    var hasChanges=false;
    groups.forEach(function(group){
      var items=Array.isArray(delta[group[0]])?delta[group[0]]:[];
      if(!items.length)return;
      hasChanges=true;
      var card=node("div","adaptive-delta-card");
      var head=node("div","adaptive-delta-head");
      head.appendChild(node("strong","",group[1]));head.appendChild(badge(fmtNumber(items.length),"badge-cyan"));card.appendChild(head);
      var list=node("ul");
      items.slice(0,8).forEach(function(item){list.appendChild(node("li","",item));});
      card.appendChild(list);
      if(items.length>8)card.appendChild(node("small","","+ "+fmtNumber(items.length-8)+" تغييرات أخرى"));
      changes.appendChild(card);
    });
    if(!hasChanges)changes.appendChild(node("div","adaptive-inline-empty","لا يوجد تغير مادي مقارنة بالحالة السابقة."));
    container.appendChild(changes);

    // === Application Intelligence Panel (Phase 8) ===
    var appIntel=panel("APP_INTELLIGENCE","ذكاء واستكشاف التطبيق والتحقق الآمن (Application Intelligence)");
    appIntel.id="adaptive-app-intelligence-section";

    // 1. Mapping Summary Sub-section
    var topoObs=observations.find(function(o){return o.observation_type==="APPLICATION_TOPOLOGY";});
    var topo=topoObs&&topoObs.value&&typeof topoObs.value==="object"?topoObs.value:null;
    var apiAssessmentObs=observations.find(function(o){return o.observation_type==="API_CONTRACT_ASSESSMENT";});
    var apiAssessment=apiAssessmentObs&&apiAssessmentObs.value&&typeof apiAssessmentObs.value==="object"?apiAssessmentObs.value:null;
    var postureAssessmentObs=observations.find(function(o){return o.observation_type==="SECURITY_POSTURE_ASSESSMENT";});
    var postureAssessment=postureAssessmentObs&&postureAssessmentObs.value&&typeof postureAssessmentObs.value==="object"?postureAssessmentObs.value:null;

    function countObs(type){
      return observations.filter(function(o){return o.observation_type===type;}).length;
    }

    var pagesCount=topo&&topo.pages_count!==undefined?topo.pages_count:countObs("APPLICATION_PAGE_DISCOVERED");
    var endpointsCount=topo&&topo.endpoints_count!==undefined?topo.endpoints_count:countObs("APPLICATION_ENDPOINT_DISCOVERED");
    var formsCount=topo&&topo.forms_count!==undefined?topo.forms_count:countObs("APPLICATION_FORM_DISCOVERED");
    var scriptsCount=topo&&topo.scripts_count!==undefined?topo.scripts_count:countObs("APPLICATION_SCRIPT_DISCOVERED");
    var authSurfacesCount=topo&&topo.auth_surfaces_count!==undefined?topo.auth_surfaces_count:countObs("APPLICATION_AUTH_SURFACE_DISCOVERED");
    var openapiDocsCount=topo&&topo.openapi_docs_count!==undefined?topo.openapi_docs_count:(apiAssessment&&apiAssessment.schema_url?1:countObs("APPLICATION_OPENAPI_DISCOVERED"));
    var apisCount=apiAssessment&&apiAssessment.total_operations!==undefined?apiAssessment.total_operations:(apiAssessment&&apiAssessment.documented_paths_count!==undefined?apiAssessment.documented_paths_count:countObs("UNDOCUMENTED_API_ENDPOINT"));

    var mappingCompleteness=(topo&&topo.completeness)||(apiAssessment&&apiAssessment.completeness)||(endpointsCount>0?"COMPLETE":"NOT_MAPPED");
    var mappingDuration=topo&&topo.crawl_duration_ms?fmtNumber(topo.crawl_duration_ms)+" ms":(topoObs&&topoObs.provenance&&topoObs.provenance.duration_ms?fmtNumber(topoObs.provenance.duration_ms)+" ms":"—");

    var summarySection=node("div","app-intel-sub-section");
    var summaryHeader=node("div","app-intel-sub-header");
    summaryHeader.appendChild(node("h4","","ملخص استكشاف طوبولوجيا التطبيق (Application Mapping Summary)"));
    var summaryHeaderMeta=node("div");
    summaryHeaderMeta.appendChild(completenessBadge(mappingCompleteness));
    summaryHeader.appendChild(summaryHeaderMeta);
    summarySection.appendChild(summaryHeader);

    var mappingGrid=node("div","app-mapping-grid");
    function appCard(label,val,sub){
      var card=node("div","app-mapping-card");
      card.appendChild(node("span","",label));
      card.appendChild(node("strong","",val));
      card.appendChild(node("small","",sub));
      return card;
    }
    mappingGrid.appendChild(appCard("صفحات الويب (Pages)",fmtNumber(pagesCount),"تم استكشافها"));
    mappingGrid.appendChild(appCard("نقاط النهاية (Endpoints)",fmtNumber(endpointsCount),"مسارات نشطة"));
    mappingGrid.appendChild(appCard("واجهات برمجة التطبيقات (APIs)",fmtNumber(apisCount),apiAssessment&&apiAssessment.spec_version?("OpenAPI "+apiAssessment.spec_version):"عمليات ومسارات"));
    mappingGrid.appendChild(appCard("النماذج (Forms)",fmtNumber(formsCount),"حقول إدخال مدققة"));
    mappingGrid.appendChild(appCard("السكربتات (Scripts)",fmtNumber(scriptsCount),"ملفات جافاسكربت"));
    mappingGrid.appendChild(appCard("وثائق OpenAPI",fmtNumber(openapiDocsCount),openapiDocsCount?"مواصفة مقروءة":"غير متوفرة"));
    mappingGrid.appendChild(appCard("أسطح المصادقة (Auth Surfaces)",fmtNumber(authSurfacesCount),"صفحات دخول وتسجيل"));
    mappingGrid.appendChild(appCard("اكتمال الاستكشاف والمدة",statusLabel(mappingCompleteness),"المدة: "+mappingDuration));
    summarySection.appendChild(mappingGrid);
    appIntel.appendChild(summarySection);

    // 2. Material Changes Sub-section
    var changesSection=node("div","app-intel-sub-section");
    var changesHeader=node("div","app-intel-sub-header");
    changesHeader.appendChild(node("h4","","التغييرات المادية في طوبولوجيا التطبيق (Material Changes)"));
    changesSection.appendChild(changesHeader);

    var appChanges=[
      {
        title:"نقاط نهاية مضافة (New Endpoints)",
        items:(delta.added_entities||[]).filter(function(k){return k.indexOf("ENDPOINT:")===0||k.indexOf("PAGE:")===0;})
          .concat((delta.added_observations||[]).filter(function(k){return k.indexOf("APPLICATION_ENDPOINT_DISCOVERED:")===0||k.indexOf("APPLICATION_PAGE_DISCOVERED:")===0;}))
      },
      {
        title:"نقاط نهاية محذوفة (Endpoints Removed)",
        items:(delta.removed_entities||[]).filter(function(k){return k.indexOf("ENDPOINT:")===0||k.indexOf("PAGE:")===0;})
          .concat((delta.removed_observations||[]).filter(function(k){return k.indexOf("APPLICATION_ENDPOINT_DISCOVERED:")===0||k.indexOf("APPLICATION_PAGE_DISCOVERED:")===0;}))
      },
      {
        title:"نماذج جديدة (New Forms)",
        items:(delta.added_entities||[]).filter(function(k){return k.indexOf("FORM:")===0;})
          .concat((delta.added_observations||[]).filter(function(k){return k.indexOf("APPLICATION_FORM_DISCOVERED:")===0;}))
      },
      {
        title:"واجهات API جديدة (New APIs / Shadow APIs)",
        items:(delta.added_entities||[]).filter(function(k){return k.indexOf("API_ENDPOINT:")===0||k.indexOf("OPENAPI_DOCUMENT:")===0;})
          .concat((delta.added_observations||[]).filter(function(k){return k.indexOf("UNDOCUMENTED_API_ENDPOINT:")===0||k.indexOf("API_CONTRACT_FINDING:")===0;}))
      },
      {
        title:"سكربتات برمجية جديدة (New Scripts)",
        items:(delta.added_entities||[]).filter(function(k){return k.indexOf("SCRIPT:")===0;})
          .concat((delta.added_observations||[]).filter(function(k){return k.indexOf("APPLICATION_SCRIPT_DISCOVERED:")===0;}))
      },
      {
        title:"أسطح مصادقة جديدة (New Auth Surfaces)",
        items:(delta.added_entities||[]).filter(function(k){return k.indexOf("AUTH_SURFACE:")===0;})
          .concat((delta.added_observations||[]).filter(function(k){return k.indexOf("APPLICATION_AUTH_SURFACE_DISCOVERED:")===0;}))
      }
    ];

    var hasAppChanges=false;
    var appChangesGrid=node("div","app-delta-group");
    appChanges.forEach(function(cat){
      if(!cat.items.length)return;
      hasAppChanges=true;
      var card=node("div","adaptive-delta-card");
      var head=node("div","adaptive-delta-head");
      head.appendChild(node("strong","",cat.title));
      head.appendChild(badge(fmtNumber(cat.items.length),"badge-cyan"));
      card.appendChild(head);
      var list=node("ul");
      cat.items.slice(0,6).forEach(function(it){list.appendChild(node("li","",it));});
      card.appendChild(list);
      if(cat.items.length>6)card.appendChild(node("small","","+ "+fmtNumber(cat.items.length-6)+" عناصر أخرى"));
      appChangesGrid.appendChild(card);
    });

    if(hasAppChanges){
      changesSection.appendChild(appChangesGrid);
    }else{
      changesSection.appendChild(node("div","adaptive-inline-empty","لم تسفر هذه الدورة عن تغييرات مادية جديدة في بنية أو نقاط نهاية التطبيق (No material delta in application surface)."));
    }
    appIntel.appendChild(changesSection);

    // 3. Worker Activity Sub-section
    var workerSection=node("div","app-intel-sub-section");
    var workerHeader=node("div","app-intel-sub-header");
    workerHeader.appendChild(node("h4","","نشاط عمال التحقق المصرح لهم (Authorized Worker Activity)"));
    workerSection.appendChild(workerHeader);

    var appWorkerNames=["ApplicationMapper","SecurityPostureValidator","ApiContractValidator"];
    var workerDecisions=decisions.filter(function(d){return appWorkerNames.indexOf(d.collector)!==-1;});
    var workerRows=[];

    appWorkerNames.forEach(function(wName){
      var dec=workerDecisions.find(function(d){return d.collector===wName;});
      var wObs=observations.filter(function(o){return o.collector===wName;});
      if(!dec&&!wObs.length)return;

      var reason=(dec&&(dec.reason||dec.rationale))||(wName==="ApplicationMapper"?"استكشاف طوبولوجيا وبنية التطبيق":(wName==="SecurityPostureValidator"?"فحص الوضع الأمني ومحددات النطاق":"التحقق من عقد ومواصفات API"));
      var policyResult=(dec&&dec.decision==="BLOCKED")?node("span","badge badge-amber","محجوب بالسياسة (BLOCKED)"):node("span","badge badge-cyan","مصرح به (PASS)");
      var execStatus=dec?dec.status:(wObs.length?"EXECUTED_YIELD":"SKIPPED");

      var findingsCount=0;
      var durationText="—";
      if(wName==="ApplicationMapper"){
        findingsCount=0;
        if(topo&&topo.crawl_duration_ms)durationText=fmtNumber(topo.crawl_duration_ms)+" ms";
      }else if(wName==="SecurityPostureValidator"){
        findingsCount=countObs("POSTURE_FINDING")||(postureAssessment?postureAssessment.findings_count:0);
        if(postureAssessmentObs&&postureAssessmentObs.provenance&&postureAssessmentObs.provenance.duration_ms){
          durationText=fmtNumber(postureAssessmentObs.provenance.duration_ms)+" ms";
        }
      }else if(wName==="ApiContractValidator"){
        findingsCount=countObs("API_CONTRACT_FINDING")+countObs("UNDOCUMENTED_API_ENDPOINT");
        if(apiAssessmentObs&&apiAssessmentObs.provenance&&apiAssessmentObs.provenance.duration_ms){
          durationText=fmtNumber(apiAssessmentObs.provenance.duration_ms)+" ms";
        }
      }

      workerRows.push({
        values:[
          textPair(collectorLabel(wName),wName),
          reason,
          policyResult,
          badge(statusLabel(execStatus),"adaptive-status-"+String(execStatus).toLowerCase()),
          fmtNumber(findingsCount),
          durationText
        ]
      });
    });

    if(workerRows.length){
      workerSection.appendChild(table(["العامل (Worker)","سبب الاختيار (Trigger / Rationale)","فحص السياسة (Policy)","حالة التنفيذ","النتائج المرصودة","المدة"],workerRows));
    }else{
      workerSection.appendChild(node("div","adaptive-inline-empty","لم تتطلب هذه الدورة تشغيل عمال تحقق التطبيق (لم تكن هناك شروط تفعيل أو تم الوصول للتشبع مسبقاً)."));
    }
    appIntel.appendChild(workerSection);

    // 4. Validation Results Sub-section
    var validationSection=node("div","app-intel-sub-section");
    var validationHeader=node("div","app-intel-sub-header");
    validationHeader.appendChild(node("h4","","نتائج فحوصات الوضع الأمني وعقود API (Validation Results)"));
    validationSection.appendChild(validationHeader);

    var postureFindings=observations.filter(function(o){return o.observation_type==="POSTURE_FINDING";});
    var apiFindings=observations.filter(function(o){return o.observation_type==="API_CONTRACT_FINDING";});
    var undocApiObs=observations.filter(function(o){return o.observation_type==="UNDOCUMENTED_API_ENDPOINT";});

    var validationItems=[];
    postureFindings.forEach(function(o){
      var v=o.value||{};
      validationItems.push({
        status:v.status||"OBSERVED",
        severity:v.severity||"MEDIUM",
        rule_id:v.rule_id||"POSTURE_CHECK",
        target:v.target_url||v.url||run.target,
        evidence:v.evidence||v.description||"—"
      });
    });
    apiFindings.forEach(function(o){
      var v=o.value||{};
      var targetStr=(v.method?v.method+" ":"")+(v.path||run.target);
      validationItems.push({
        status:v.status||"OBSERVED",
        severity:v.severity||"MEDIUM",
        rule_id:v.rule_id||"API_CONTRACT_FINDING",
        target:targetStr,
        evidence:v.evidence||v.description||v.detail||"—"
      });
    });
    undocApiObs.forEach(function(o){
      var v=o.value||{};
      validationItems.push({
        status:"OBSERVED",
        severity:"INFO",
        rule_id:"UNDOCUMENTED_API_ENDPOINT",
        target:v.path||o.natural_key||"—",
        evidence:"مسار API نشط مرصود لم يرد في وثيقة OpenAPI المتاحة"
      });
    });

    if(validationItems.length){
      var valRows=validationItems.map(function(item){
        return {
          values:[
            validationBadge(item.status,item.severity),
            severityBadge(item.severity),
            textPair(ruleLabel(item.rule_id),item.rule_id),
            item.target||"—",
            item.evidence||"—"
          ]
        };
      });
      validationSection.appendChild(table(["الحالة (Status)","الخطورة","فحص التحقق (Rule)","الهدف / المسار","الدليل المرصود"],valRows));
    }else{
      var safeEmptyBox=node("div","adaptive-inline-empty");
      safeEmptyBox.appendChild(node("strong","","لم تسفر الفحوصات المنفذة عن أي انحرافات أو نتائج سلبية مرصودة."));
      safeEmptyBox.appendChild(node("p","scan-footnote","ملاحظة: هذا الفحص محدود وآمن في نطاق أهدافه المصرح بها، ولا يُعتبر ضماناً شاملاً لخلو التطبيق من الثغرات."));
      validationSection.appendChild(safeEmptyBox);
    }

    var disclaimer=node("div","app-disclaimer-note");
    disclaimer.appendChild(node("strong","","مبدأ الحوكمة الآمنة: "));
    disclaimer.appendChild(document.createTextNode("تخضع كافة أدوات استكشاف التطبيق وعمال التحقق لسياسة فحص صارمة، غير تخريبية، ومحدودة (Strictly non-destructive, read-only, and bounded). لا تمثل النتائج فحصاً شاملاً لكافة فئات الثغرات."));
    validationSection.appendChild(disclaimer);

    appIntel.appendChild(validationSection);
    container.appendChild(appIntel);

    // === Authorization Intelligence Panel (Phase 9) ===
    var authIntel=panel("AUTH_INTELLIGENCE","التحقق من التفويض والمصادقة (Authorization & API Security)");
    authIntel.id="adaptive-auth-intelligence-section";

    // 1. Personas / Auth Contexts Sub-section
    var personasSection=node("div","app-intel-sub-section");
    var personasHeader=node("div","app-intel-sub-header");
    personasHeader.appendChild(node("h4","","شخصيات الاختبار وسياقات المصادقة (Authenticated Personas)"));
    personasSection.appendChild(personasHeader);

    var authContextObs=observations.filter(function(o){return o.observation_type==="AUTH_CONTEXT_OBSERVED";});
    var personaRows=[];
    authContextObs.forEach(function(o){
      var val=o.value||{};
      var roleCls=val.persona_role==="ADMINISTRATOR"?"badge badge-crimson":val.persona_role==="PRIVILEGED_USER"?"badge badge-amber":"badge badge-cyan";
      var statusBadge=val.status==="ACTIVE"?badge("نشط","badge-emerald"):badge("منتهي","badge-amber");
      personaRows.push({
        values:[
          textPair(val.name||val.context_id,val.context_id),
          node("span",roleCls,val.persona_role||val.role_hint||"STANDARD_USER"),
          val.context_type||"BEARER_TOKEN",
          val.credential_preview||"[REDACTED]",
          statusBadge
        ]
      });
    });

    if(personaRows.length){
      personasSection.appendChild(table(["اسم الشخصية (Persona)","الدور (Role)","نوع المصادقة","المعاينة الآمنة (Fingerprint)","الحالة"],personaRows));
    }else{
      personasSection.appendChild(node("div","adaptive-inline-empty","لا توجد شخصيات مصادقة مسجلة في هذه الدورة (فحص غير مصادق / Anonymous فقط)."));
    }
    authIntel.appendChild(personasSection);

    // 2. Authorization Differential & Matrix Sub-section
    var matrixSection=node("div","app-intel-sub-section");
    var matrixHeader=node("div","app-intel-sub-header");
    matrixHeader.appendChild(node("h4","","فحوصات التفويض التفاضلية (BOLA & BFLA Differentials)"));
    matrixSection.appendChild(matrixHeader);

    var diffObs=observations.filter(function(o){
      return o.observation_type==="AUTHORIZATION_DIFFERENTIAL"||o.observation_type==="AUTHORIZATION_VALIDATION_FAILURE";
    });

    var diffRows=[];
    diffObs.forEach(function(o){
      var v=o.value||{};
      var isBFLA=v.endpoint_path!==undefined;
      var path=isBFLA?(v.http_method||"GET")+" "+v.endpoint_path:(v.resource_type?v.resource_type+" ("+(v.object_identity_id||"—")+")":"—");
      var testedRole=v.tested_role||v.challenger_role||"—";
      var isViol=Boolean(v.is_violation);
      var verdictBadge=isViol?badge("انتهاك تفويض (VIOLATION)","badge-crimson"):badge("وصول محظور ومصرح به (ALIGNED)","badge-emerald");
      var diffReason=v.differential_reason||v.rationale||"—";

      diffRows.push({
        values:[
          path,
          badge(testedRole,"badge-cyan"),
          v.expected_allowed?"مسموح":"محظور",
          v.observed_allowed?"مسموح":"محظور",
          verdictBadge,
          diffReason
        ]
      });
    });

    if(diffRows.length){
      matrixSection.appendChild(table(["المسار / الكائن المقيّم","الدور المختبر","المتوقع","المرصود","النتيجة","التفسير والأدلة"],diffRows));
    }else{
      matrixSection.appendChild(node("div","adaptive-inline-empty","لم تسفر الدورة عن فحوصات تفاضلية للتفويض (BOLA/BFLA)."));
    }
    authIntel.appendChild(matrixSection);

    // 3. Token & Session Hygiene Sub-section
    var tokenSection=node("div","app-intel-sub-section");
    var tokenHeader=node("div","app-intel-sub-header");
    tokenHeader.appendChild(node("h4","","سلامة الرموز والجلسات وGraphQL (Token & Session Hygiene)"));
    tokenSection.appendChild(tokenHeader);

    var tokenFindings=observations.filter(function(o){
      return o.observation_type==="TOKEN_HYGIENE_FINDING";
    });

    var tokenRows=[];
    tokenFindings.forEach(function(o){
      var v=o.value||{};
      tokenRows.push({
        values:[
          validationBadge("OBSERVED",v.severity||"MEDIUM"),
          severityBadge(v.severity||"MEDIUM"),
          textPair(ruleLabel(v.rule_id||o.natural_key),v.rule_id),
          v.title||"—",
          v.description||v.evidence||"—"
        ]
      });
    });

    if(tokenRows.length){
      tokenSection.appendChild(table(["الحالة","الخطورة","الفحص (Rule)","العنوان","التفاصيل"],tokenRows));
    }else{
      tokenSection.appendChild(node("div","adaptive-inline-empty","لا توجد انحرافات في سلامة الرموز (JWTs) أو ملفات تعريف الارتباط أو استكشاف GraphQL في هذه الدورة."));
    }
    authIntel.appendChild(tokenSection);

    // 4. Governance & Policy Boundary Note
    var authDisclaimer=node("div","app-disclaimer-note");
    authDisclaimer.appendChild(node("strong","","حدود التفويض الآمن: "));
    authDisclaimer.appendChild(document.createTextNode("تخضع فحوصات التفويض لمحددات أمان قاطعة: لا يتم فحص كائنات عشوائية أو تخمين أرقام متتالية (Zero sequential guessing)، وتقتصر عمليات التدقيق على القراءة فقط افتراضياً مع حجب التعديل (Read-only default & Mutation Guard)."));
    authIntel.appendChild(authDisclaimer);

    container.appendChild(authIntel);

    // === Authenticated Application & Workflow Intelligence Panel (Phase 9) ===
    var authAppIntel=panel("AUTH_APP_INTELLIGENCE","استكشاف التطبيق المصادق وتدقيق سير العمل والحدود (Authenticated Application & Workflow Intelligence)");
    authAppIntel.id="adaptive-auth-app-intelligence-section";

    // 1. Authenticated Surface & Mutation Boundary Sub-section
    var authSurfaceSection=node("div","app-intel-sub-section");
    var authSurfaceHeader=node("div","app-intel-sub-header");
    authSurfaceHeader.appendChild(node("h4","","السطح المصادق عليه وحدود التعديل (Authenticated Surface & Mutation Guard)"));
    authSurfaceSection.appendChild(authSurfaceHeader);

    var authRouteObs=observations.filter(function(o){return o.observation_type==="AUTHENTICATED_ROUTE_OBSERVED";});
    var mutFormObs=observations.filter(function(o){return o.observation_type==="MUTATION_CAPABLE_ACTION_OBSERVED";});

    var routeRows=[];
    authRouteObs.forEach(function(o){
      var v=o.value||{};
      routeRows.push({
        values:[
          v.path||"—",
          node("span","badge badge-cyan",v.method||"GET"),
          badge(v.persona_role||"STANDARD_USER","badge-cyan"),
          fmtNumber(v.status_code||200),
          v.fingerprint?node("code","",String(v.fingerprint).slice(0,16)+"…"):"—"
        ]
      });
    });

    if(routeRows.length){
      authSurfaceSection.appendChild(table(["المسار المصادق (Path)","الأسلوب (Method)","الدور المستكشف","رمز الاستجابة","البصمة (Fingerprint)"],routeRows));
    }else{
      authSurfaceSection.appendChild(node("div","adaptive-inline-empty","لم يتم رصد مسارات مصادقة خاصة في هذه الدورة."));
    }

    if(mutFormObs.length){
      var formRows=[];
      mutFormObs.forEach(function(o){
        var v=o.value||{};
        formRows.push({
          values:[
            v.action||"—",
            node("span","badge badge-cyan",(v.method||"POST").toUpperCase()),
            badge("عملية قابلة للتعديل (MUTATION_CAPABLE)","badge-amber"),
            badge("حجب التنفيذ بالسياسة (POLICY_GUARD)","badge-crimson")
          ]
        });
      });
      var formSubHeader=node("div","app-intel-sub-header");
      formSubHeader.appendChild(node("h5","","العمليات القابلة للتعديل المحجوبة وقائياً (Mutation Guarded Actions)"));
      authSurfaceSection.appendChild(formSubHeader);
      authSurfaceSection.appendChild(table(["هدف النموذج (Action)","الأسلوب","تصنيف العملية","إلزام السياسة"],formRows));
    }

    authAppIntel.appendChild(authSurfaceSection);

    // 2. Workflow States & State Transitions Sub-section
    var wfSection=node("div","app-intel-sub-section");
    var wfHeader=node("div","app-intel-sub-header");
    wfHeader.appendChild(node("h4","","حالات سير العمل والانتقالات المصرحة (Workflow States & Transitions)"));
    wfSection.appendChild(wfHeader);

    var wfTransObs=observations.filter(function(o){return o.observation_type==="WORKFLOW_TRANSITION_OBSERVED";});

    var transRows=[];
    wfTransObs.forEach(function(o){
      var v=o.value||{};
      var isViol=Boolean(v.is_violation);
      var transBadge=isViol?badge("انتهاك انتقال (VIOLATION)","badge-crimson"):badge("انتقال محمي ومطابق (ENFORCED)","badge-emerald");
      transRows.push({
        values:[
          v.transition_id||"—",
          (v.source_state||"START")+" ➔ "+(v.destination_state||"END"),
          v.route||"—",
          badge(v.persona_role||"STANDARD_USER","badge-cyan"),
          v.expected_allowed?"مسموح":"محظور",
          v.observed_allowed?"مسموح":"محظور",
          transBadge
        ]
      });
    });

    if(transRows.length){
      wfSection.appendChild(table(["معرف الانتقال","الانتقال (Source ➔ Destination)","المسار المستهدف","الدور","المتوقع","المرصود","حالة الفحص"],transRows));
    }else{
      wfSection.appendChild(node("div","adaptive-inline-empty","لا توجد انتقالات سير عمل مفحوصة في هذه الدورة."));
    }
    authAppIntel.appendChild(wfSection);

    // 3. Authenticated Differential & Session Boundaries Sub-section
    var authDiffSection=node("div","app-intel-sub-section");
    var authDiffHeader=node("div","app-intel-sub-header");
    authDiffHeader.appendChild(node("h4","","الفروقات التفاضلية بين الأدوار وحدود الجلسات (Role Differentials & Session Boundaries)"));
    authDiffSection.appendChild(authDiffHeader);

    var authDiffObs=observations.filter(function(o){return o.observation_type==="AUTHENTICATED_DIFFERENTIAL";});

    var authDiffRows=[];
    authDiffObs.forEach(function(o){
      var v=o.value||{};
      var isViol=Boolean(v.is_violation);
      var verdictBadge=isViol?badge("وصول غير متوقع (VIOLATION)","badge-crimson"):badge("فارق تفويض مطابق (EXPECTED)","badge-emerald");
      authDiffRows.push({
        values:[
          v.route||"—",
          (v.role_a||"ADMIN")+" (HTTP "+(v.status_code_a||200)+")",
          (v.role_b||"USER")+" (HTTP "+(v.status_code_b||403)+")",
          verdictBadge,
          v.rationale||"—"
        ]
      });
    });

    if(authDiffRows.length){
      authDiffSection.appendChild(table(["المسار المقارن","الشخصية أ (Persona A)","الشخصية ب (Persona B)","النتيجة التفاضلية","التفسير والأدلة"],authDiffRows));
    }else{
      authDiffSection.appendChild(node("div","adaptive-inline-empty","لم تسفر الدورة عن مقارنات تفاضلية إضافية بين الأدوار."));
    }

    var appAuthDisclaimer=node("div","app-disclaimer-note");
    appAuthDisclaimer.appendChild(node("strong","","مبدأ الحوكمة الآمنة لسير العمل: "));
    appAuthDisclaimer.appendChild(document.createTextNode("يتم تقييم مسارات سير العمل واستكشاف الأدوار عبر حظر تام لأي تعديل تلقائي على بيانات التطبيق (Zero uncontrolled mutation). تقتصر الفحوصات على المسارات المصرح بها وضمن نفس النطاق الأصل (Same-origin boundary)."));
    authDiffSection.appendChild(appAuthDisclaimer);

    authAppIntel.appendChild(authDiffSection);
    container.appendChild(authAppIntel);

    // === DAST & Injection Validation Intelligence Panel (Phase 9) ===
    var dastIntel=panel("DAST_INTELLIGENCE","استخبارات التحقق الديناميكي والحقن (DAST & Injection Validation Intelligence)");
    dastIntel.id="adaptive-dast-intelligence-section";

    var dastVerdictsSection=node("div","app-intel-sub-section");
    var dastVerdictsHeader=node("div","app-intel-sub-header");
    dastVerdictsHeader.appendChild(node("h4","","نتائج الفحص وإثباتات القابلية للاستغلال (DAST Exploitability Verdicts)"));
    dastVerdictsSection.appendChild(dastVerdictsHeader);

    var dastObs=observations.filter(function(o){
      return o.observation_type==="INJECTION_SIGNAL_OBSERVED"||(o.natural_key&&o.natural_key.indexOf("dast_finding:")===0);
    });

    var dastRows=[];
    dastObs.forEach(function(o){
      var v=o.value||{};
      var verd=String(v.verdict||"CONFIRMED").toUpperCase();
      var verdClass="badge-emerald";
      if(verd==="CONFIRMED"){
        verdClass="badge-crimson";
      }else if(verd==="SQL_ERROR_SIGNAL"||verd==="CONTROL_DIFFERENTIAL_OBSERVED"||verd==="TIMING_SIGNAL_OBSERVED"){
        verdClass="badge-amber";
      }
      dastRows.push({
        values:[
          v.title||o.natural_key||"—",
          v.parameter||"—",
          badge(verd,verdClass),
          Math.round(Number(v.confidence||o.confidence||0.8)*100)+"%",
          v.proof_summary||"—"
        ]
      });
    });

    if(dastRows.length){
      dastVerdictsSection.appendChild(table(["العنوان / المؤشر","المعامل المستهدف","النتيجة الجنائية (Verdict)","الثقة","ملخص الإثبات (Proof Summary)"],dastRows));
    }else{
      dastVerdictsSection.appendChild(node("div","adaptive-inline-empty","لم تسفر الدورة عن مؤشرات استغلال أو ثغرات حقن مؤكدة."));
    }
    dastIntel.appendChild(dastVerdictsSection);

    var dastDisclaimer=node("div","app-disclaimer-note");
    dastDisclaimer.appendChild(node("strong","","حوكمة سلامة الحمولات والحدود الوقائية (Payload Safety & Stop-on-Proof): "));
    dastDisclaimer.appendChild(document.createTextNode("تقتصر جميع اختبارات الحقن الديناميكي على حمولات قياس آمنة وغير مدمجة وغير متلفة (LOW_IMPACT_PROBE / Non-destructive canaries). يتم التوقف فور إثبات النتيجة (Stop-on-first-proof) بميزانية محدودة (أقصى 4 طلبات لكل معامل) لضمان استقرار الهدف ومنع الإغراق."));
    dastIntel.appendChild(dastDisclaimer);

    container.appendChild(dastIntel);

    // === Business Logic Intelligence Panel (Phase A9) ===
    var blIntel=panel("BUSINESS_LOGIC_INTELLIGENCE","استخبارات منطق الأعمال والقواعد الحتمية (Business Logic Intelligence)");
    blIntel.id="adaptive-business-logic-section";

    var blVerdictsSection=node("div","app-intel-sub-section");
    var blVerdictsHeader=node("div","app-intel-sub-header");
    blVerdictsHeader.appendChild(node("h4","","قواعد العمل والقيود المفحوصة (Business Rules & Invariants)"));
    blVerdictsSection.appendChild(blVerdictsHeader);

    var blObs=observations.filter(function(o){
      return o.observation_type==="BUSINESS_LOGIC_SIGNAL_OBSERVED"||(o.natural_key&&o.natural_key.indexOf("bl_finding:")===0);
    });

    var blRows=[];
    blObs.forEach(function(o){
      var v=o.value||{};
      var verd=String(v.verdict||"CONFIRMED_VIOLATION").toUpperCase();
      var verdClass="badge-emerald";
      if(verd==="CONFIRMED_VIOLATION"||verd==="VIOLATION"){
        verdClass="badge-crimson";
      }else if(verd==="INCONCLUSIVE"||verd==="ERROR"){
        verdClass="badge-amber";
      }
      blRows.push({
        values:[
          v.title||o.natural_key||"—",
          v.rule_type||"—",
          badge(verd,verdClass),
          Math.round(Number(v.confidence||o.confidence||0.9)*100)+"%",
          v.summary||v.contradiction||"—"
        ]
      });
    });

    if(blRows.length){
      blVerdictsSection.appendChild(table(["القاعدة / العملية","نوع القاعدة (Rule Type)","النتيجة الجنائية (Verdict)","الثقة","ملخص الإثبات والمخالفة"],blRows));
    }else{
      blVerdictsSection.appendChild(node("div","adaptive-inline-empty","لم تسفر الدورة عن مخالفات مؤكدة لقواعد العمل أو قيود سير العمل."));
    }
    blIntel.appendChild(blVerdictsSection);

    var blDisclaimer=node("div","app-disclaimer-note");
    blDisclaimer.appendChild(node("strong","","حوكمة التحقق من منطق الأعمال (Business Logic Governance & Dual-Control): "));
    blDisclaimer.appendChild(document.createTextNode("تخضع جميع اختبارات منطق الأعمال لميزانية تحقق حتمية (Bounded Validation) تمنع تنفيذ العمليات الحقيقية التخريبية أو الحركات المالية غير المصرح بها، مع التحقق الصارم من ضوابط الفصل بين المهام (Separation of Duties)."));
    blIntel.appendChild(blDisclaimer);

    container.appendChild(blIntel);

    // === Controlled Exploitability Proof Panel (Phase B9) ===
    var expIntel=panel("CONTROLLED_EXPLOITABILITY","إثبات الاستغلالية المنضبطة (Controlled Exploitability Proof)");
    expIntel.id="adaptive-exploitability-section";

    var expSection=node("div","app-intel-sub-section");
    var expHeader=node("div","app-intel-sub-header");
    expHeader.appendChild(node("h4","","إثباتات الاستغلالية المنضبطة وتصنيف الأثر (Exploitability Proofs & Impact)"));
    expSection.appendChild(expHeader);

    var expObs=observations.filter(function(o){
      return o.observation_type==="EXPLOITABILITY_SIGNAL_OBSERVED"||(o.natural_key&&o.natural_key.indexOf("exp_finding:")===0);
    });

    var expRows=[];
    expObs.forEach(function(o){
      var v=o.value||{};
      var verd=String(v.verdict||"CONFIRMED_EXPLOITABLE").toUpperCase();
      var verdClass="badge-emerald";
      if(verd==="CONFIRMED_EXPLOITABLE"){
        verdClass="badge-crimson";
      }else if(verd==="UNEXPLOITABLE_MITIGATED"){
        verdClass="badge-cyan";
      }else if(verd==="INCONCLUSIVE_BOUNDED"||verd==="POLICY_RESTRICTED"){
        verdClass="badge-amber";
      }
      expRows.push({
        values:[
          v.title||o.natural_key||"—",
          v.impact_class||"INTEGRITY",
          badge(verd,verdClass),
          Math.round(Number(v.confidence||o.confidence||0.95)*100)+"%",
          v.summary||"—"
        ]
      });
    });

    if(expRows.length){
      expSection.appendChild(table(["نقطة النهاية / الثغرة","تصنيف الأثر الأمني (Impact Class)","نتيجة الاستغلالية (Verdict)","الثقة","ملخص الإثبات والتحقق"],expRows));
    }else{
      expSection.appendChild(node("div","adaptive-inline-empty","لم تسفر الدورة عن إثباتات استغلالية مؤكدة بالبراهين المنضبطة."));
    }
    expIntel.appendChild(expSection);

    var expDisclaimer=node("div","app-disclaimer-note");
    expDisclaimer.appendChild(node("strong","","حوكمة إثبات الاستغلالية المنضبطة (Controlled Proof & Rollback Governance): "));
    expDisclaimer.appendChild(document.createTextNode("تعتمد المنصة مبدأ البراهين الصغرى (Minimum Viable Proof) وتتوقف فورياً عند ثبوت الدليل الأول، مع الاسترجاع التلقائي (Automatic Rollback) والتحقق الجنائي من سلامة الحالة دون أي أثر استغلالي تخريبي."));
    expIntel.appendChild(expDisclaimer);

    container.appendChild(expIntel);

    // === Continuous Retest & Verified Closure Panel (Phase C9) ===
    var retestIntel=panel("CONTINUOUS_RETEST","إعادة الاختبار المستمر والإغلاق المؤكد (Continuous Retest & Verified Closure)");
    retestIntel.id="adaptive-retest-section";

    var retestSection=node("div","app-intel-sub-section");
    var retestHeader=node("div","app-intel-sub-header");
    retestHeader.appendChild(node("h4","","سجل إعادة الاختبار ودورة حياة الثغرات (Finding Lifecycle & Verification Verdicts)"));
    retestSection.appendChild(retestHeader);

    var retestObs=observations.filter(function(o){
      return o.observation_type==="RETEST_VERDICT_OBSERVED"||o.observation_type==="REGRESSION_ALERT_OBSERVED"||o.observation_type==="RETEST_SIGNAL_OBSERVED"||(o.natural_key&&o.natural_key.indexOf("retest_")===0);
    });

    var retestRows=[];
    retestObs.forEach(function(o){
      var v=o.value||{};
      var verd=String(v.verdict||v.new_lifecycle_state||"CLOSED_VERIFIED").toUpperCase();
      var verdClass="badge-emerald";
      if(verd==="CLOSED_VERIFIED"||verd==="VERIFIED_FIXED"){
        verdClass="badge-emerald";
      }else if(verd==="REGRESSED"||verd==="REOPENED"||verd==="STILL_VULNERABLE"){
        verdClass="badge-crimson";
      }else if(verd==="REMEDIATION_REPORTED"||verd==="INCONCLUSIVE_RETRY"){
        verdClass="badge-amber";
      }
      retestRows.push({
        values:[
          v.finding_id||o.natural_key||"—",
          badge(v.new_lifecycle_state||verd,verdClass),
          badge(verd,verdClass),
          Math.round(Number(v.confidence||o.confidence||0.95)*100)+"%",
          v.reasoning||v.evidence_summary||v.summary||"—"
        ]
      });
    });

    if(retestRows.length){
      retestSection.appendChild(table(["معرف الثغرة (Finding ID)","حالة دورة الحياة (Lifecycle State)","نتيجة الفحص (Verdict)","الثقة","تقرير التحقق والدليل الجنائي"],retestRows));
    }else{
      retestSection.appendChild(node("div","adaptive-inline-empty","لم تسفر الدورة عن أحداث إعادة اختبار أو إغلاق مؤكد بعد."));
    }
    retestIntel.appendChild(retestSection);

    var retestDisclaimer=node("div","app-disclaimer-note");
    retestDisclaimer.appendChild(node("strong","","حوكمة الإغلاق المؤكد ومنع الإغلاق الزائف (Zero False Closure & Continuous Retest Governance): "));
    retestDisclaimer.appendChild(document.createTextNode("لا تُغلق الثغرات استناداً إلى تصريحات برمجية أو نقرات يدوية أو اختفاء غير مفسر؛ يتطلب الإغلاق دليلاً حتمياً يُثبت معالجة السبب الجذري، مع الرصد الدائم للانتكاسات (Regression Detection) التي تُعيد فتح الثغرة فورياً مع كامل سجلها التاريخي."));
    retestIntel.appendChild(retestDisclaimer);

    container.appendChild(retestIntel);

    var evidence=panel("EVIDENCE","الأدلة المرصودة");
    evidence.id="adaptive-evidence-section";
    if(observations.length){
      var evidenceRows=observations.slice(0,80).map(function(item){
        return {values:[originCell(item),item.observation_type||"—",textPair(item.natural_key,collectorLabel(item.collector)),Math.round(Number(item.confidence||0)*100)+"%",fmtTime(item.observed_at)]};
      });
      evidence.appendChild(table(["الأصل","نوع الدليل","القيمة / المصدر","الثقة","الرصد"],evidenceRows));
    }else evidence.appendChild(node("div","adaptive-inline-empty","لا توجد ملاحظات دليل قابلة للعرض في هذه الدورة."));
    evidence.appendChild(node("p","scan-footnote","الحمولات الخام للـcollectors محجوبة عمداً؛ تعرض الصفحة الملاحظات المطبّعة فقط."));
    container.appendChild(evidence);

    var hypothesisPanel=panel("WHAT_WE_SUSPECT","ماذا تشتبه به BreachSignal؟");
    hypothesisPanel.id="adaptive-hypotheses-section";
    if(hypotheses.length){
      var hypothesisRows=hypotheses.map(function(item){
        return {values:[badge(statusLabel(item.state),"adaptive-status-"+String(item.state||"").toLowerCase()),textPair(hypothesisLabel(item.type),item.type),item.entity||"—",Math.round(Number(item.confidence||0)*100)+"%",fmtNumber(item.supporting_evidence_count)+" دعم · "+fmtNumber(item.contradicting_evidence_count)+" تعارض",item.rationale||"—"]};
      });
      hypothesisPanel.appendChild(table(["الحالة","الفرضية","الكيان","الثقة","الأدلة","التفسير"],hypothesisRows));
    }else hypothesisPanel.appendChild(node("div","adaptive-inline-empty","لم تنشئ القواعد فرضية مبررة من الأدلة الحالية."));
    container.appendChild(hypothesisPanel);

    var decisionsPanel=panel("WHY_THIS_ACTION","لماذا اختار المخطط هذه الإجراءات؟");
    decisionsPanel.id="adaptive-decisions-section";
    if(decisions.length){
      var decisionRows=decisions.map(function(item){
        var target=item.input&&item.input.target?item.input.target:run.target;
        return {className:"decision-"+String(item.decision||"").toLowerCase(),values:[badge(statusLabel(item.decision),"adaptive-decision-"+String(item.decision||"").toLowerCase()),textPair(actionLabel(item.action),collectorLabel(item.collector)),target||"—",item.reason||item.rationale||"—",item.policy_profile||item.policy_class||"—",statusLabel(item.status)]};
      });
      decisionsPanel.appendChild(table(["القرار","الإجراء","الهدف","السبب","السياسة","حالة التنفيذ"],decisionRows));
    }else decisionsPanel.appendChild(node("div","adaptive-inline-empty","لا توجد قرارات مخطط محفوظة لهذه الدورة."));
    container.appendChild(decisionsPanel);

    var stop=node("div","cyber-panel adaptive-stop-panel");
    stop.id="adaptive-stop-section";
    var stopText=node("div");
    stopText.appendChild(node("span","panel-tag","WHY_IT_STOPPED"));
    stopText.appendChild(node("h3","","لماذا توقفت الدورة؟"));
    stopText.appendChild(node("p","",stopLabel(loop.stop_reason||run.status)));
    var meta=node("div","adaptive-stop-meta");
    meta.appendChild(node("span","","Iterations: "+fmtNumber(loop.iterations||0)));
    meta.appendChild(node("span","","Collector executions: "+fmtNumber(loop.collector_executions||0)));
    meta.appendChild(node("span","","Run: "+(run.id||"—")));
    meta.appendChild(node("span","","آخر تحديث: "+fmtTime(run.updated_at)));
    stop.appendChild(stopText);stop.appendChild(meta);container.appendChild(stop);
    updateRunSelect();
  }
  async function load(requestedRun){
    var sequence=++requestSeq;
    state("loading","جارٍ قراءة الحالة التكيفية…","يتم تحميل البيانات الملتزمة من SQLite.");
    try{
      var runsResponse=await api("/api/adaptive/runs?limit=50&offset=0");
      if(!runsResponse.ok)throw new Error(await errorText(runsResponse));
      var runsPayload=await runsResponse.json();
      if(sequence!==requestSeq)return;
      runs=Array.isArray(runsPayload.items)?runsPayload.items:[];
      if(!runs.length){selectedRun="";updateRunSelect();state("empty","لا توجد دورة تكيفية محفوظة بعد.","نفّذ فحصاً من تبويب فاحص النطاقات ثم عد إلى هنا.");return;}
      var requestedExists=runs.some(function(item){return item.id===requestedRun;});
      var selectedExists=runs.some(function(item){return item.id===selectedRun;});
      selectedRun=requestedExists?requestedRun:selectedExists?selectedRun:runs[0].id;
      updateRunSelect();
      var encoded=encodeURIComponent(selectedRun);
      var responses=await Promise.all([
        api("/api/adaptive/runs/"+encoded),
        api("/api/adaptive/runs/"+encoded+"/observations?limit=200&offset=0"),
        api("/api/adaptive/runs/"+encoded+"/hypotheses?limit=200&offset=0"),
        api("/api/adaptive/runs/"+encoded+"/decisions?limit=200&offset=0")
      ]);
      for(var i=0;i<responses.length;i++){if(!responses[i].ok)throw new Error(await errorText(responses[i]));}
      var bodies=await Promise.all(responses.map(function(response){return response.json();}));
      if(sequence!==requestSeq)return;
      render({detail:bodies[0],observations:Array.isArray(bodies[1].items)?bodies[1].items:[],hypotheses:Array.isArray(bodies[2].items)?bodies[2].items:[],decisions:Array.isArray(bodies[3].items)?bodies[3].items:[]});
    }catch(error){
      if(sequence!==requestSeq)return;
      state("error","تعذر تحميل الذكاء التكيفي.",String(error&&error.message?error.message:error));
    }
  }
  function bind(){
    var tab=byId("tab-btn-adaptive");
    if(tab)tab.addEventListener("click",function(){void load("");});
    var refresh=byId("btn-refresh-adaptive");
    if(refresh)refresh.addEventListener("click",function(){void load(selectedRun);});
    var select=byId("adaptive-run-select");
    if(select)select.addEventListener("change",function(){if(select.value)void load(select.value);});
  }
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",bind);else bind();
})();
