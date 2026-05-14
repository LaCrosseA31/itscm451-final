// =============================================================================
// Agentic Context Layer — Neo4j CMDB Graph Initialization Script
// =============================================================================
// PURPOSE:  Populate a mock CMDB in Neo4j with nodes and relationships that
//           model the dependency chain:
//           Sarah Jenkins -> HR Department -> SAP_PRD_DB -> Oracle_Exadata_Node_04
//
// ARCHITECTURAL TRADEOFF (DELIBERATE):
//   All Cypher queries in the harness are limited to 2 hops maximum.
//   This means a query starting from "Sarah Jenkins" can reach "SAP_PRD_DB"
//   (2 hops), but CANNOT reach "Oracle_Exadata_Node_04" (3 hops away).
//   This is an intentional design limitation to demonstrate a routing failure
//   scenario and is documented as a known architectural tradeoff.
//
// DEPENDENCY CHAIN (Full — 3 hops):
//   (Sarah Jenkins)-[:MEMBER_OF]->(HR)-[:DEPENDS_ON]->(SAP_PRD_DB)-[:RUNS_ON]->(Oracle_Exadata_Node_04)
//        hop 1                      hop 2                           hop 3
//
// PROVENANCE: graph_init.cypher — All data is hardcoded. No dynamic generation.
// =============================================================================

// --- Step 1: Clean slate — remove all existing nodes and relationships ---
MATCH (n) DETACH DELETE n;

// --- Step 2: Create Person nodes (Service Desk users / employees) ---
CREATE (sarah:Person {
  name: "Sarah Jenkins",
  employee_id: "EMP-4421",
  role: "HR Payroll Specialist",
  email: "s.jenkins@company.com",
  location: "Building_A_Floor_3"
})

CREATE (mike:Person {
  name: "Mike Chen",
  employee_id: "EMP-5502",
  role: "Financial Analyst",
  email: "m.chen@company.com",
  location: "Building_B_Floor_2"
})

CREATE (priya:Person {
  name: "Priya Patel",
  employee_id: "EMP-3310",
  role: "Sales Manager",
  email: "p.patel@company.com",
  location: "Building_A_Floor_1"
})

CREATE (james:Person {
  name: "James Wilson",
  employee_id: "EMP-6678",
  role: "IT Support Technician",
  email: "j.wilson@company.com",
  location: "Building_C_Floor_1"
})

// --- Step 3: Create Department nodes ---
CREATE (hr:Department {
  name: "HR",
  department_id: "DEPT-HR-001",
  cost_center: "CC-4400",
  criticality: "high",
  description: "Human Resources — manages payroll, benefits, and employee lifecycle."
})

CREATE (it:Department {
  name: "IT",
  department_id: "DEPT-IT-001",
  cost_center: "CC-1000",
  criticality: "critical",
  description: "Information Technology — manages all infrastructure and applications."
})

CREATE (finance:Department {
  name: "Finance",
  department_id: "DEPT-FIN-001",
  cost_center: "CC-2200",
  criticality: "high",
  description: "Finance — manages general ledger, reporting, and budget."
})

CREATE (sales:Department {
  name: "Sales",
  department_id: "DEPT-SALES-001",
  cost_center: "CC-3300",
  criticality: "medium",
  description: "Sales — manages customer relationships and revenue pipeline."
})

// --- Step 4: Create Configuration Item (CI) nodes ---

// Application-level CI: SAP Production Database
CREATE (sap:CI {
  name: "SAP_PRD_DB",
  ci_id: "CI-SAP-PRD-001",
  ci_type: "Application_Database",
  environment: "Production",
  vendor: "SAP SE",
  version: "S/4HANA 2023",
  criticality: "critical",
  sla_tier: "Platinum",
  description: "SAP S/4HANA Production Database — serves all ERP modules including HR Payroll."
})

// Infrastructure-level CI: Oracle Exadata Database Machine
CREATE (oracle:CI {
  name: "Oracle_Exadata_Node_04",
  ci_id: "CI-ORA-EXA-004",
  ci_type: "Database_Infrastructure",
  environment: "Production",
  vendor: "Oracle Corporation",
  version: "Exadata X9M",
  criticality: "critical",
  sla_tier: "Platinum",
  description: "Oracle Exadata Database Machine Node 04 — physical infrastructure hosting SAP_PRD_DB."
})

// Finance ERP Module — separate CI from SAP for Finance dept
CREATE (fin_erp:CI {
  name: "Finance_ERP_Module",
  ci_id: "CI-FIN-ERP-001",
  ci_type: "Application_Database",
  environment: "Production",
  vendor: "SAP SE",
  version: "S/4HANA Finance 2023",
  criticality: "high",
  sla_tier: "Gold",
  description: "Finance ERP module for GL, AP/AR, and financial reporting."
})

// CRM for Sales department
CREATE (crm:CI {
  name: "Salesforce_CRM",
  ci_id: "CI-CRM-001",
  ci_type: "Cloud_Service",
  environment: "Production",
  vendor: "Salesforce",
  version: "Enterprise",
  criticality: "high",
  sla_tier: "Gold",
  description: "Salesforce CRM — customer relationship management for Sales team."
})

// Network CI for additional graph richness
CREATE (fw:CI {
  name: "Firewall_DMZ_01",
  ci_id: "CI-FW-DMZ-001",
  ci_type: "Network_Appliance",
  environment: "Production",
  vendor: "Palo Alto",
  criticality: "critical",
  description: "DMZ firewall — sits between user network and data center."
})

// Corporate Intranet Portal
CREATE (portal:CI {
  name: "Corp_Intranet_Portal",
  ci_id: "CI-PORTAL-001",
  ci_type: "Web_Application",
  environment: "Production",
  vendor: "Internal",
  criticality: "medium",
  sla_tier: "Silver",
  description: "Corporate intranet portal for self-service HR, IT, and knowledge base."
})

// File Server
CREATE (fileshare:CI {
  name: "NetApp_FileServer_01",
  ci_id: "CI-NAS-001",
  ci_type: "Storage_Infrastructure",
  environment: "Production",
  vendor: "NetApp",
  criticality: "high",
  sla_tier: "Gold",
  description: "NetApp file server hosting department shared drives and user home directories."
})

// SAN (Storage Area Network) — deeper infrastructure
CREATE (san:CI {
  name: "SAN_Storage_Cluster_01",
  ci_id: "CI-SAN-001",
  ci_type: "Storage_Infrastructure",
  environment: "Production",
  vendor: "Pure Storage",
  criticality: "critical",
  sla_tier: "Platinum",
  description: "Pure Storage SAN cluster — backend for file server and database storage."
})

// --- Step 5: Create Relationships (the dependency chain) ---

// Hop 1: Sarah Jenkins is a MEMBER_OF the HR Department
CREATE (sarah)-[:MEMBER_OF {since: "2019-03-15"}]->(hr)

// Mike Chen is a MEMBER_OF Finance
CREATE (mike)-[:MEMBER_OF {since: "2021-06-01"}]->(finance)

// Priya Patel is a MEMBER_OF Sales
CREATE (priya)-[:MEMBER_OF {since: "2020-01-10"}]->(sales)

// James Wilson is a MEMBER_OF IT
CREATE (james)-[:MEMBER_OF {since: "2018-09-22"}]->(it)

// Hop 2: HR Department DEPENDS_ON SAP Production Database
CREATE (hr)-[:DEPENDS_ON {
  dependency_type: "application",
  impact: "critical",
  notes: "HR payroll, benefits, and time tracking all require SAP_PRD_DB."
}]->(sap)

// Finance DEPENDS_ON Finance ERP Module
CREATE (finance)-[:DEPENDS_ON {
  dependency_type: "application",
  impact: "critical",
  notes: "Finance GL, reporting, and budget all require Finance_ERP_Module."
}]->(fin_erp)

// Sales DEPENDS_ON Salesforce CRM
CREATE (sales)-[:DEPENDS_ON {
  dependency_type: "application",
  impact: "high",
  notes: "Sales pipeline, customer data, and forecasting require Salesforce."
}]->(crm)

// Hop 3: SAP_PRD_DB RUNS_ON Oracle Exadata Node 04
// NOTE: This is the 3rd hop from Sarah Jenkins.
// With a 2-hop query limit, this relationship is UNREACHABLE from the Person node.
CREATE (sap)-[:RUNS_ON {
  hosting_type: "dedicated",
  data_center: "DC-East-01",
  rack: "R-14-B"
}]->(oracle)

// Finance ERP also RUNS_ON Oracle (shared infrastructure)
CREATE (fin_erp)-[:RUNS_ON {
  hosting_type: "shared",
  data_center: "DC-East-01",
  rack: "R-14-B"
}]->(oracle)

// File server RUNS_ON SAN (4th hop from any person — even deeper)
CREATE (fileshare)-[:RUNS_ON {
  hosting_type: "dedicated",
  data_center: "DC-East-01",
  rack: "R-08-A"
}]->(san)

// Oracle RUNS_ON SAN (deep chain: Person->Dept->CI->Oracle->SAN = 4 hops)
CREATE (oracle)-[:RUNS_ON {
  hosting_type: "shared",
  data_center: "DC-East-01",
  rack: "R-14-B"
}]->(san)

// Additional relationships for graph context
CREATE (it)-[:MANAGES]->(sap)
CREATE (it)-[:MANAGES]->(oracle)
CREATE (it)-[:MANAGES]->(fw)
CREATE (it)-[:MANAGES]->(fin_erp)
CREATE (it)-[:MANAGES]->(crm)
CREATE (it)-[:MANAGES]->(portal)
CREATE (it)-[:MANAGES]->(fileshare)
CREATE (it)-[:MANAGES]->(san);

// --- Step 6: Create indexes for query performance ---
CREATE INDEX person_name IF NOT EXISTS FOR (p:Person) ON (p.name);
CREATE INDEX ci_name IF NOT EXISTS FOR (c:CI) ON (c.name);
CREATE INDEX dept_name IF NOT EXISTS FOR (d:Department) ON (d.name);

// =============================================================================
// VERIFICATION QUERY (run manually to confirm graph structure):
//   MATCH path = (p:Person {name: "Sarah Jenkins"})-[*1..3]->(target)
//   RETURN path
//
// EXPECTED RESULT: 3 paths showing the full chain through HR -> SAP_PRD_DB -> Oracle
//
// 2-HOP LIMITED QUERY (what the harness actually uses):
//   MATCH (p:Person {name: "Sarah Jenkins"})-[*1..2]->(ci:CI)
//   RETURN ci.name
//
// EXPECTED RESULT: Only "SAP_PRD_DB" — Oracle_Exadata_Node_04 is NOT reachable.
// =============================================================================
